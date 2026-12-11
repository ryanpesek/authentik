"""Source stage logic"""

from dataclasses import replace
from typing import Any
from urllib.parse import urlencode
from uuid import uuid4

from django.http import HttpRequest, HttpResponse
from django.urls import reverse
from django.utils.text import slugify
from django.utils.timezone import now
from guardian.shortcuts import get_anonymous_user

from authentik.core.models import Source, User
from authentik.core.sources.flow_manager import (
    PLAN_CONTEXT_SOURCE_MATCH_FAILURE,
    PLAN_CONTEXT_SOURCE_MATCH_FAILURE_CONFIG,
    QS_SOURCE_FLOW,
    SESSION_KEY_OVERRIDE_FLOW_TOKEN,
    MatchFailureConfig,
    add_pending_source_flow,
    clear_source_flow_session,
    get_final_redirect,
    has_pending_source_flow,
    restore_context,
    set_source_flow_session,
)
from authentik.core.types import UILoginButton
from authentik.enterprise.stages.source.models import SourceStage
from authentik.flows.challenge import (
    Challenge,
    ChallengeResponse,
    HttpChallengeResponse,
    RedirectChallenge,
)
from authentik.flows.models import FlowToken, in_memory_stage
from authentik.flows.planner import (
    PLAN_CONTEXT_IS_REDIRECTED,
    PLAN_CONTEXT_IS_RESTORED,
    PLAN_CONTEXT_REDIRECT,
    FlowPlan,
)
from authentik.flows.stage import ChallengeStageView, StageView
from authentik.lib.utils.time import timedelta_from_string
from authentik.sources.oauth.models import OAuthSource
from authentik.sources.saml.models import SAMLSource

PLAN_CONTEXT_RESUME_TOKEN = "resume_token"  # nosec


class SourceStageView(ChallengeStageView):
    """Suspend the current flow execution and send the user to a source,
    after which this flow execution is resumed."""

    source: Source
    login_button: UILoginButton

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        current_stage: SourceStage = self.executor.current_stage
        source: Source = (
            Source.objects.filter(pk=current_stage.source_id).select_subclasses().first()
        )
        if not source:
            self.logger.warning("Source does not exist")
            return self.executor.stage_invalid("Source does not exist")
        self.source = source
        self.login_button = source.ui_login_button(self.request)
        if not self.login_button:
            self.logger.warning("Source does not have a UI login button")
            return self.executor.stage_invalid("Invalid source")
        restore_token = self.executor.plan.context.get(PLAN_CONTEXT_IS_RESTORED)
        override_token = self.request.session.get(SESSION_KEY_OVERRIDE_FLOW_TOKEN)
        if restore_token and override_token and restore_token.pk == override_token.pk:
            clear_source_flow_session(self.request)
            self.executor.plan.context.pop(PLAN_CONTEXT_SOURCE_MATCH_FAILURE_CONFIG, None)
            return self.executor.stage_ok()
        return super().dispatch(request, *args, **kwargs)

    def get_challenge(self, *args, **kwargs) -> Challenge:
        current_stage: SourceStage = self.executor.current_stage
        self.executor.plan.context.pop(PLAN_CONTEXT_SOURCE_MATCH_FAILURE, None)
        self.executor.plan.context.pop(PLAN_CONTEXT_SOURCE_MATCH_FAILURE_CONFIG, None)
        if current_stage.resume_on_match_failures:
            self.executor.plan.context[PLAN_CONTEXT_SOURCE_MATCH_FAILURE_CONFIG] = (
                MatchFailureConfig(
                    reasons=current_stage.resume_on_match_failures,
                    source_pk=str(current_stage.source_id),
                    stage_pk=str(current_stage.pk),
                )
            )
        resume_token = self.create_flow_token()
        stages = [in_memory_stage(SourceStageFinal)]
        context = {PLAN_CONTEXT_IS_REDIRECTED: self.executor.flow}
        challenge = self.login_button.challenge
        login_url = self.get_login_url()
        if not login_url:
            set_source_flow_session(self.request, resume_token, stages, context)
            return challenge
        # The source's login view selects this tab's flow. Until a login does, return to
        # this one, unless the session already returns to one that a login can still select
        pending_id = add_pending_source_flow(self.request, resume_token, stages, context)
        if not has_pending_source_flow(self.request):
            set_source_flow_session(self.request, resume_token, stages, context)
        challenge.initial_data["to"] = f"{login_url}?{urlencode({QS_SOURCE_FLOW: pending_id})}"
        return challenge

    def get_login_url(self) -> str | None:
        """URL of the source's login view, when the login button redirects to it, so that
        the login request can select this tab's flow"""
        challenge = self.login_button.challenge
        if not isinstance(challenge, RedirectChallenge):
            return None
        if isinstance(self.source, OAuthSource):
            view = "authentik_sources_oauth:oauth-client-login"
        elif isinstance(self.source, SAMLSource):
            view = "authentik_sources_saml:login"
        else:
            return None
        login_url = reverse(view, kwargs={"source_slug": self.source.slug})
        if challenge.initial_data.get("to") != login_url:
            return None
        return login_url

    def get_resume_plan(self) -> FlowPlan:
        """The plan that the resume token saves, which ends at this request's `next`, unless
        it already has a redirect. When the source returns, the session's `next` is that of
        the last flow executor request from any tab of the same browser."""
        plan = self.executor.plan
        if PLAN_CONTEXT_REDIRECT in plan.context:
            return plan
        return replace(
            plan,
            context={**plan.context, PLAN_CONTEXT_REDIRECT: get_final_redirect(self.request)},
        )

    def create_flow_token(self) -> FlowToken:
        """Save the current flow state in a token that can be used to resume this flow"""
        pending_user: User = self.get_pending_user()
        if pending_user.is_anonymous or not pending_user.pk:
            pending_user = get_anonymous_user()
        current_stage: SourceStage = self.executor.current_stage
        identifier = slugify(f"ak-source-stage-{current_stage.name}-{str(uuid4())}")
        # Don't check for validity here, we only care if the token exists
        tokens = FlowToken.objects.filter(identifier=identifier)
        valid_delta = timedelta_from_string(current_stage.resume_timeout)
        if not tokens.exists():
            return FlowToken.objects.create(
                expires=now() + valid_delta,
                user=pending_user,
                identifier=identifier,
                flow=self.executor.flow,
                _plan=FlowToken.pickle(self.get_resume_plan()),
            )
        token = tokens.first()
        # Check if token is expired and rotate key if so
        if token.is_expired:
            token.expire_action()
        return token

    def challenge_valid(self, response: ChallengeResponse) -> HttpResponse:
        # Completion happens via dispatch(), not here.
        return HttpChallengeResponse(self._get_challenge())


class SourceStageFinal(StageView):
    """Dynamic stage injected in the source flow manager. This is injected in the
    flow the source flow manager picks (authentication or enrollment), and will run at the end.
    This stage uses the override flow token to resume execution of the initial flow the
    source stage is bound to."""

    def dispatch(self, *args, **kwargs):
        token: FlowToken = self.request.session.get(SESSION_KEY_OVERRIDE_FLOW_TOKEN)
        if not token:
            clear_source_flow_session(self.request)
            return self.executor.stage_invalid("Flow token is invalid or expired")
        try:
            token.refresh_from_db()
        except FlowToken.DoesNotExist:
            clear_source_flow_session(self.request)
            return self.executor.stage_invalid("Flow token is invalid or expired")
        if token.is_expired:
            token.expire_action()
            clear_source_flow_session(self.request)
            return self.executor.stage_invalid("Flow token is invalid or expired")
        self.logger.info("Replacing source flow with overridden flow", flow=token.flow.slug)
        plan = token.plan
        restore_context(plan, self.executor.plan.context)
        plan.context.pop(PLAN_CONTEXT_SOURCE_MATCH_FAILURE_CONFIG, None)
        plan.context[PLAN_CONTEXT_IS_RESTORED] = token
        response = plan.to_redirect(self.request, token.flow)
        token.delete()
        return response
