package pages

import "github.com/dlukt/bind-admin/internal/bind"

const OperationResultID = "bind-operation-result"

type OperationsData struct {
	Unit          string
	Targets       bind.OperationTargets
	TargetProblem BindProblem
	CacheActions  []bind.CacheAction
	Result        OperationResult
}

type OperationResult struct {
	Title      string
	Message    string
	Detail     string
	Zone       bind.ZoneID
	Validation bind.DraftValidation
	Serial     *uint32
	DNS        bind.DNSDiagnostic
	Problem    BindProblem
}

func operationSubmit(path string) string {
	return "if (!$_bindOperationBusy) { @post('" + path + "', {contentType: 'form', retry: 'never', openWhenHidden: true}) }"
}

const operationFeedbackEvent = `
if (evt.detail.el.hasAttribute('data-bind-operation')) {
	switch (evt.detail.type) {
		case 'started':
			$_bindOperationFailed = false;
			el.textContent = el.dataset.pending;
			break;
		case 'error':
		case 'retries-failed':
			$_bindOperationFailed = true;
			el.textContent = el.dataset.failed;
			break;
		case 'finished':
			if (!$_bindOperationFailed) {
				el.textContent = '';
				document.getElementById('bind-operation-result')?.focus();
			}
	}
}`
