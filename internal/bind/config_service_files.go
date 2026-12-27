package bind

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"path/filepath"
	"strings"
)

// These files are referenced by named outside the include and masterfile graphs.
type configServiceFile struct {
	kind string
	path string
}

type configIncludeReference struct {
	kind, path, target string
}

func (b *Instance) settingIncludeReference(kind, name string) (*configIncludeReference, error) {
	if !filepath.IsAbs(name) || strings.ContainsAny(name, "*?[\\") {
		return nil, ErrConfigSettingReference
	}
	path, err := b.resolveServiceFile(configServiceFile{kind: kind, path: name})
	if err != nil {
		return nil, err
	}
	return &configIncludeReference{kind: kind, path: name, target: path.absolute()}, nil
}

// An attachment is one complete declaration with an optional header or
// trailing comment. Check the expanded snapshot that will be validated and
// activated so a replaced source cannot introduce a second statement.
func (s *configScan) checkAttachedDeclaration(reference *configIncludeReference) error {
	file := s.files[reference.target]
	if file == nil {
		return ErrConfigSettingReference
	}
	var declarations []configStatement
	for _, stmt := range s.statements {
		if stmt.start.file == file {
			declarations = append(declarations, stmt)
		}
		if stmt.keyword == "view" && reference.kind == "key" {
			for _, child := range stmt.body {
				if child.start.file == file {
					declarations = append(declarations, child)
				}
			}
		}
	}
	if len(declarations) != 1 {
		return ErrConfigSettingReference
	}
	stmt := declarations[0]
	if _, ok := configBlockName(stmt); !ok || stmt.keyword != reference.kind || !stmt.hasFileRange() ||
		skipTrivia(file.text[:stmt.start.offset]) != "" || skipTrivia(file.text[stmt.end.offset:]) != "" {
		return ErrConfigSettingReference
	}
	for i, include := range s.includes {
		if i+1 == stmt.start.include && include.Target == reference.target && include.Name == reference.path {
			continue
		}
		if include.Parent == stmt.start.include || include.Target == reference.target {
			return ErrConfigSettingReference
		}
	}
	return nil
}

func (b *Instance) resolveServiceFile(ref configServiceFile) (resolvedPath, error) {
	var path resolvedPath
	var err error
	if ref.kind == "log" {
		path, err = b.write.resolvePath("", ref.path, true)
	} else {
		path, err = b.read.resolve("", ref.path)
	}
	if err != nil || (path.info != nil && !path.info.Mode().IsRegular()) {
		return resolvedPath{}, ErrConfigSettingReference
	}
	// Permit operator-managed group access to private key material.
	if (ref.kind == "key" || ref.kind == "key-file") && path.info.Mode().Perm()&0o007 != 0 {
		return resolvedPath{}, ErrConfigSettingReference
	}
	return path, nil
}

func (s *configScan) serviceFiles(visit func(configServiceFile, configStatement)) {
	for _, stmt := range s.statements {
		switch stmt.keyword {
		case "tls":
			for _, child := range stmt.body {
				switch child.keyword {
				case "key-file", "cert-file", "ca-file", "dhparam-file":
					if name, err := child.path(); err == nil {
						visit(configServiceFile{child.keyword, absoluteBINDPath(s.directory, name)}, child)
					}
				}
			}
		case "logging":
			for _, channel := range stmt.body {
				if channel.keyword != "channel" {
					continue
				}
				for _, child := range channel.body {
					if child.keyword != "file" {
						continue
					}
					token, _, err := nextConfigToken(child.arguments())
					if err == nil && token.kind == '"' {
						visit(configServiceFile{"log", absoluteBINDPath(s.directory, token.value())}, child)
					}
				}
			}
		}
	}
}

func (b *Instance) guardConfigServiceFiles(ctx context.Context, draft *Draft, inputs *candidateInputs, before, after *configScan, attached *configIncludeReference) error {
	previous := make(map[configServiceFile]int)
	before.serviceFiles(func(ref configServiceFile, _ configStatement) { previous[ref]++ })

	draft.servicePaths = make(map[configServiceFile]string)
	if attached != nil {
		if err := after.checkAttachedDeclaration(attached); err != nil {
			return err
		}
		draft.servicePaths[configServiceFile{attached.kind, attached.path}] = attached.target
	}

	guarded := make(map[string]bool)
	for _, base := range draft.bases {
		guarded[base.Path] = true
	}

	var failure error
	after.serviceFiles(func(ref configServiceFile, stmt configStatement) {
		if failure != nil {
			return
		}
		if err := ctx.Err(); err != nil {
			failure = err
			return
		}
		if previous[ref] > 0 {
			previous[ref]--
			return
		}
		path, err := b.resolveServiceFile(ref)
		if err != nil {
			failure = stmt.problem(err)
			return
		}
		target := path.absolute()
		draft.servicePaths[ref] = target
		if ref.kind == "log" || guarded[target] {
			return
		}
		_, text, err := inputs.read("", target)
		if err != nil {
			failure = stmt.problem(ErrConfigSettingReference)
			return
		}
		draft.bases = append(draft.bases, FileRevision{Path: target, Exists: true, Digest: sha256.Sum256([]byte(text))})
		guarded[target] = true
	})
	if failure != nil {
		return failure
	}
	return checkTLSCredentials(after, inputs, draft.servicePaths)
}

func checkTLSCredentials(scan *configScan, inputs *candidateInputs, refs map[configServiceFile]string) error {
	for _, stmt := range scan.statements {
		if stmt.keyword != "tls" {
			continue
		}
		files := collectOptions(stmt.body)
		var changed bool
		for _, kind := range []string{"key-file", "cert-file", "ca-file"} {
			if file, _ := files.single(kind); file != nil {
				name, _ := file.statement.path()
				changed = changed || refs[configServiceFile{kind, absoluteBINDPath(scan.directory, name)}] != ""
			}
		}
		if !changed {
			continue
		}

		load := func(kind string) (string, error) {
			file, err := files.single(kind)
			if err != nil || file == nil {
				return "", err
			}
			name, err := file.statement.path()
			if err != nil {
				return "", err
			}
			path, err := scan.instance.resolveServiceFile(configServiceFile{kind, absoluteBINDPath(scan.directory, name)})
			if err != nil {
				return "", err
			}
			_, text, err := inputs.read("", path.absolute())
			return text, err
		}

		key, keyErr := load("key-file")
		cert, certErr := load("cert-file")
		ca, caErr := load("ca-file")
		if keyErr != nil || certErr != nil || caErr != nil {
			return stmt.problem(ErrConfigSettingReference)
		}
		if len(files["key-file"]) != 0 || len(files["cert-file"]) != 0 {
			if _, err := tls.X509KeyPair([]byte(cert), []byte(key)); err != nil {
				return stmt.problem(ErrConfigSettingCredentials)
			}
		}
		if len(files["ca-file"]) != 0 && !x509.NewCertPool().AppendCertsFromPEM([]byte(ca)) {
			return stmt.problem(ErrConfigSettingCredentials)
		}
	}
	return nil
}

func (b *Instance) verifyConfigServiceFiles(ctx context.Context, draft *Draft) error {
	for ref, expected := range draft.servicePaths {
		if err := ctx.Err(); err != nil {
			return err
		}
		path, err := b.resolveServiceFile(ref)
		if err != nil || path.absolute() != expected {
			return ErrDraftConflict
		}
	}
	return nil
}
