"""Source stage tests"""

from datetime import timedelta
from urllib.parse import parse_qs, urlencode, urlparse

from django.conf import settings
from django.contrib.auth.models import AnonymousUser
from django.http import HttpResponse
from django.urls import reverse
from django.utils.timezone import now
from guardian.shortcuts import get_anonymous_user

from authentik.core.models import Session, Source, SourceUserMatchingModes, User
from authentik.core.sources.flow_manager import (
    PLAN_CONTEXT_SOURCE_MATCH_FAILURE,
    PLAN_CONTEXT_SOURCE_MATCH_FAILURE_CONFIG,
    QS_SOURCE_FLOW,
    SESSION_KEY_OVERRIDE_FLOW_TOKEN,
    SESSION_KEY_SOURCE_FLOW_CONTEXT,
    SESSION_KEY_SOURCE_FLOW_PENDING,
    SESSION_KEY_SOURCE_FLOW_STAGES,
    SOURCE_FLOW_PENDING_MAX,
    MatchFailureConfig,
)
from authentik.core.sources.matcher import MatchFailure, MatchFailureReason
from authentik.core.tests.utils import (
    RequestFactory,
    create_test_brand,
    create_test_flow,
    create_test_user,
)
from authentik.core.user_switching import SESSION_KEY_ADD_USER
from authentik.enterprise.stages.source.models import SourceStage
from authentik.enterprise.stages.source.stage import SourceStageFinal
from authentik.flows.models import (
    Flow,
    FlowDesignation,
    FlowStageBinding,
    FlowToken,
    in_memory_stage,
)
from authentik.flows.planner import (
    PLAN_CONTEXT_IS_REDIRECTED,
    PLAN_CONTEXT_IS_RESTORED,
    PLAN_CONTEXT_PENDING_USER,
    PLAN_CONTEXT_REDIRECT,
    PLAN_CONTEXT_USER_SWITCH_ADD_USER,
    FlowPlan,
)
from authentik.flows.tests import APIFlowTestCase
from authentik.flows.views.executor import SESSION_KEY_PLAN
from authentik.lib.generators import generate_id
from authentik.policies.denied import AccessDeniedResponse
from authentik.sources.oauth.models import OAuthSource, UserOAuthSourceConnection
from authentik.sources.oauth.views.callback import OAuthSourceFlowManager
from authentik.sources.plex.models import PlexSource
from authentik.sources.saml.models import SAMLSource
from authentik.sources.saml.processors.response import SAMLSourceFlowManager
from authentik.stages.identification.models import IdentificationStage, UserFields
from authentik.stages.password import BACKEND_INBUILT
from authentik.stages.password.models import PasswordStage
from authentik.stages.user_login.models import UserLoginStage


class TestSourceStage(APIFlowTestCase):
    """Source stage tests"""

    def setUp(self):
        self.request_factory = RequestFactory()
        self.source = SAMLSource.objects.create(
            slug=generate_id(),
            issuer_override="authentik",
            allow_idp_initiated=True,
            pre_authentication_flow=create_test_flow(),
        )

    def create_source_plan(self, source, resume_on_match_failures: list[str]):
        """Create a suspended Source Stage plan for a source."""
        flow = create_test_flow(FlowDesignation.AUTHENTICATION)
        stage = SourceStage.objects.create(
            name=generate_id(),
            source=source,
            resume_on_match_failures=resume_on_match_failures,
        )
        binding = FlowStageBinding.objects.create(target=flow, stage=stage, order=10)
        plan = FlowPlan(flow_pk=flow.pk.hex)
        plan.append(binding)
        if resume_on_match_failures:
            plan.context[PLAN_CONTEXT_SOURCE_MATCH_FAILURE_CONFIG] = MatchFailureConfig(
                reasons=resume_on_match_failures,
                source_pk=str(source.pk),
                stage_pk=str(stage.pk),
            )
        token = FlowToken.objects.create(
            expires=now() + timedelta(minutes=30),
            user=get_anonymous_user(),
            identifier=generate_id(),
            flow=flow,
            _plan=FlowToken.pickle(plan),
        )
        request = self.request_factory.get("/", user=AnonymousUser())
        request.session[SESSION_KEY_OVERRIDE_FLOW_TOKEN] = token
        request.session[SESSION_KEY_SOURCE_FLOW_STAGES] = [in_memory_stage(SourceStageFinal)]
        request.session[SESSION_KEY_SOURCE_FLOW_CONTEXT] = {
            PLAN_CONTEXT_IS_REDIRECTED: flow,
        }
        request.session.save()
        return request, token

    def create_oauth_source_plan(self, resume: bool):
        """Create a suspended Source Stage plan for an OAuth source."""
        source = OAuthSource.objects.create(
            name=generate_id(),
            slug=generate_id(),
            provider_type="openidconnect",
            authorization_url="",
            profile_url="",
            consumer_key="",
            user_matching_mode=SourceUserMatchingModes.EMAIL_LINK,
        )
        reasons = [MatchFailureReason.MISSING_PROPERTY] if resume else []
        request, token = self.create_source_plan(source, reasons)
        return source, request, token

    def test_missing_match_property_resume(self):
        """Missing OIDC properties can resume an opted-in parent flow."""
        source, request, token = self.create_oauth_source_plan(resume=True)
        userinfo = {"sub": generate_id()}
        manager = OAuthSourceFlowManager(
            source,
            request,
            userinfo["sub"],
            {"info": userinfo},
            {"oauth_userinfo": userinfo},
        )

        response = manager.get_flow()

        self.assertEqual(response.status_code, 302)
        self.assertFalse(FlowToken.objects.filter(pk=token.pk).exists())
        self.assertFalse(UserOAuthSourceConnection.objects.filter(source=source).exists())
        restored_plan: FlowPlan = request.session[SESSION_KEY_PLAN]
        self.assertEqual(restored_plan.context["oauth_userinfo"], userinfo)
        self.assertEqual(
            restored_plan.context[PLAN_CONTEXT_SOURCE_MATCH_FAILURE],
            MatchFailure(
                reason=MatchFailureReason.MISSING_PROPERTY,
                property="email",
                source_slug=source.slug,
            ),
        )
        self.assertNotIn(
            PLAN_CONTEXT_SOURCE_MATCH_FAILURE_CONFIG,
            restored_plan.context,
        )
        request.session.save()
        self.client.cookies[settings.SESSION_COOKIE_NAME] = request.session.session_key
        with self.assertFlowFinishes():
            self.client.get(
                reverse("authentik_api:flow-executor", kwargs={"flow_slug": token.flow.slug})
            )
        session = self.client.session
        self.assertNotIn(SESSION_KEY_OVERRIDE_FLOW_TOKEN, session)
        self.assertNotIn(SESSION_KEY_SOURCE_FLOW_STAGES, session)
        self.assertNotIn(SESSION_KEY_SOURCE_FLOW_CONTEXT, session)

    def test_missing_match_property_default_denies(self):
        """Missing OIDC properties retain the existing behavior by default."""
        source, request, token = self.create_oauth_source_plan(resume=False)
        userinfo = {"sub": generate_id()}
        manager = OAuthSourceFlowManager(
            source,
            request,
            userinfo["sub"],
            {"info": userinfo},
            {"oauth_userinfo": userinfo},
        )

        response = manager.get_flow()

        self.assertIsInstance(response, AccessDeniedResponse)
        self.assertTrue(FlowToken.objects.filter(pk=token.pk).exists())
        self.assertFalse(UserOAuthSourceConnection.objects.filter(source=source).exists())

    def test_missing_match_property_expired_token_denies(self):
        """Missing OIDC properties cannot resume an expired parent flow."""
        source, request, token = self.create_oauth_source_plan(resume=True)
        token.expires = now() - timedelta(seconds=1)
        token.save(update_fields=("expires",))
        userinfo = {"sub": generate_id()}
        manager = OAuthSourceFlowManager(
            source,
            request,
            userinfo["sub"],
            {"info": userinfo},
            {"oauth_userinfo": userinfo},
        )

        response = manager.get_flow()

        self.assertIsInstance(response, AccessDeniedResponse)
        self.assertFalse(FlowToken.objects.filter(pk=token.pk).exists())
        self.assertFalse(UserOAuthSourceConnection.objects.filter(source=source).exists())
        self.assertNotIn(SESSION_KEY_OVERRIDE_FLOW_TOKEN, request.session)
        self.assertNotIn(SESSION_KEY_SOURCE_FLOW_STAGES, request.session)
        self.assertNotIn(SESSION_KEY_SOURCE_FLOW_CONTEXT, request.session)

    def test_saml_missing_match_property_resume(self):
        """SAML sources use the generic matching failure resume behavior."""
        request, token = self.create_source_plan(self.source, [MatchFailureReason.MISSING_PROPERTY])
        manager = SAMLSourceFlowManager.__new__(SAMLSourceFlowManager)
        manager.source = self.source
        manager.request = request
        manager.policy_context = {"saml_response": b"<Response />"}

        failure = MatchFailure(
            reason=MatchFailureReason.MISSING_PROPERTY,
            property="email",
            source_slug=self.source.slug,
        )

        response = manager.handle_match_failure(failure)

        self.assertEqual(response.status_code, 302)
        self.assertFalse(FlowToken.objects.filter(pk=token.pk).exists())
        restored_plan: FlowPlan = request.session[SESSION_KEY_PLAN]
        self.assertEqual(restored_plan.context["saml_response"], b"<Response />")
        self.assertEqual(restored_plan.context[PLAN_CONTEXT_SOURCE_MATCH_FAILURE], failure)

    def executor_url(self, flow: Flow, query: str | None = None) -> str:
        """Flow executor URL for a flow, with the query of the flow interface's URL"""
        url = reverse("authentik_api:flow-executor", kwargs={"flow_slug": flow.slug})
        if query is not None:
            url += "?" + urlencode({"query": query})
        return url

    def assert_source_challenge(self, response: HttpResponse, flow: Flow, source: Source) -> str:
        """Assert that the Source Stage redirects to the source's login view, with the ID of
        this tab's pending flow, and return the URL"""
        login_url = reverse(
            (
                "authentik_sources_oauth:oauth-client-login"
                if isinstance(source, OAuthSource)
                else "authentik_sources_saml:login"
            ),
            kwargs={"source_slug": source.slug},
        )
        challenge = self.assertStageResponse(
            response, flow, component="xak-flow-redirect", final_redirect=False
        )
        to = urlparse(challenge["to"])
        self.assertEqual(to.path, login_url)
        self.assertIn(parse_qs(to.query)[QS_SOURCE_FLOW][0], self.get_pending_source_flows())
        return challenge["to"]

    def get_pending_source_flows(self) -> dict[str, dict]:
        """The session's pending source flows"""
        return self.client.session.get(SESSION_KEY_SOURCE_FLOW_PENDING, {})

    def run_to_source_redirect(
        self,
        source: Source | None = None,
        query: str | None = None,
        user: User | None = None,
    ) -> tuple[Flow, SourceStage, FlowToken, str | None]:
        """Run a flow with a bound Source Stage up to the point where the user is sent
        to the source, and return the token that can resume it and the URL of the
        source's login view, if the source has one."""
        source = source or self.source
        user = user or create_test_user()
        flow = create_test_flow(FlowDesignation.AUTHENTICATION)
        stage = SourceStage.objects.create(
            name=generate_id(),
            source=source,
            resume_on_match_failures=[MatchFailureReason.MISSING_PROPERTY],
        )
        FlowStageBinding.objects.create(
            target=flow,
            stage=IdentificationStage.objects.create(
                name=generate_id(),
                user_fields=[UserFields.USERNAME],
            ),
            order=0,
        )
        FlowStageBinding.objects.create(
            target=flow,
            stage=PasswordStage.objects.create(name=generate_id(), backends=[BACKEND_INBUILT]),
            order=5,
        )
        FlowStageBinding.objects.create(target=flow, stage=stage, order=10)
        FlowStageBinding.objects.create(
            target=flow,
            stage=UserLoginStage.objects.create(
                name=generate_id(),
            ),
            order=15,
        )

        # Get user identification stage
        response = self.client.get(self.executor_url(flow, query))
        self.assertEqual(response.status_code, 200)
        self.assertStageResponse(response, flow, component="ak-stage-identification")
        # Send username
        response = self.client.post(
            self.executor_url(flow, query),
            data={"uid_field": user.username},
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertStageResponse(response, flow, component="ak-stage-password")
        # Send password
        response = self.client.post(
            self.executor_url(flow, query),
            data={"password": user.username},
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        login_url = None
        if isinstance(source, OAuthSource | SAMLSource):
            login_url = self.assert_source_challenge(response, flow, source)

        flow_token = FlowToken.objects.filter(
            identifier__startswith=f"ak-source-stage-{stage.name.lower()}"
        ).first()
        self.assertIsNotNone(flow_token)
        return flow, stage, flow_token, login_url

    def test_source_success(self):
        """Test"""
        flow, stage, flow_token, _ = self.run_to_source_redirect()
        self.assertEqual(
            flow_token.plan.context[PLAN_CONTEXT_SOURCE_MATCH_FAILURE_CONFIG],
            MatchFailureConfig(
                reasons=[MatchFailureReason.MISSING_PROPERTY],
                source_pk=str(self.source.pk),
                stage_pk=str(stage.pk),
            ),
        )
        # Hijack flow plan so we don't have to emulate the source
        session = self.client.session
        plan: FlowPlan = session[SESSION_KEY_PLAN]
        plan.insert_stage(in_memory_stage(SourceStageFinal), index=0)
        plan.context[PLAN_CONTEXT_IS_RESTORED] = flow_token
        plan.context["foo"] = "bar"
        session[SESSION_KEY_PLAN] = plan
        session.save()

        # Pretend we've just returned from the source
        with self.assertFlowFinishes() as ff:
            response = self.client.get(
                reverse("authentik_api:flow-executor", kwargs={"flow_slug": flow.slug}), follow=True
            )
            self.assertEqual(response.status_code, 200)
            self.assertStageRedirects(
                response, reverse("authentik_core:if-flow", kwargs={"flow_slug": flow.slug})
            )
        self.assertEqual(ff().context["foo"], "bar")

    def test_source_expired_token(self):
        """Test returning from the source after the resume token expired"""
        flow, _, flow_token, _ = self.run_to_source_redirect()
        flow_token.expires = now() - timedelta(seconds=1)
        flow_token.save(update_fields=("expires",))
        # Hijack flow plan so we don't have to emulate the source
        session = self.client.session
        plan: FlowPlan = session[SESSION_KEY_PLAN]
        plan.insert_stage(in_memory_stage(SourceStageFinal), index=0)
        session[SESSION_KEY_PLAN] = plan
        session.save()

        # Pretend we've just returned from the source
        response = self.client.get(
            reverse("authentik_api:flow-executor", kwargs={"flow_slug": flow.slug})
        )
        self.assertStageResponse(response, component="ak-stage-access-denied")
        session = self.client.session
        self.assertNotIn(SESSION_KEY_OVERRIDE_FLOW_TOKEN, session)
        self.assertNotIn(SESSION_KEY_SOURCE_FLOW_STAGES, session)
        self.assertNotIn(SESSION_KEY_SOURCE_FLOW_CONTEXT, session)

    def create_oauth_source(self) -> OAuthSource:
        """OAuth source without an authentication flow, which links users by email, like
        an identity verification service the Source Stage sends users to"""
        return OAuthSource.objects.create(
            name=generate_id(),
            slug=generate_id(),
            provider_type="openidconnect",
            authorization_url="https://idv.example/authorize",
            profile_url="",
            consumer_key="",
            user_matching_mode=SourceUserMatchingModes.EMAIL_LINK,
        )

    def render_source_stage(self, flow: Flow, source: Source, query: str) -> str:
        """Load a flow that waits at the Source Stage in another tab, and return the URL of
        the source's login view it redirects to"""
        response = self.client.get(self.executor_url(flow, query))
        return self.assert_source_challenge(response, flow, source)

    def login(self, login_url: str):
        """Start the source's login, as the flow interface does after the Source Stage"""
        response = self.client.get(login_url)
        self.assertEqual(response.status_code, 302)
        self.assertNotIn(QS_SOURCE_FLOW, response.url)

    def start_other_flow(self, query: str):
        """Start another flow in another tab"""
        other_flow = create_test_flow(FlowDesignation.AUTHENTICATION)
        FlowStageBinding.objects.create(
            target=other_flow,
            stage=IdentificationStage.objects.create(
                name=generate_id(),
                user_fields=[UserFields.USERNAME],
            ),
            order=0,
        )
        response = self.client.get(self.executor_url(other_flow, query))
        self.assertStageResponse(response, other_flow, component="ak-stage-identification")

    def return_from_oauth_source(
        self, source: OAuthSource, user: User, current_user: User | None = None
    ):
        """Complete the OAuth source's callback in the test client's session"""
        request = self.request_factory.get("/", user=current_user or AnonymousUser())
        request.session = self.client.session
        userinfo = {"sub": generate_id(), "email": user.email}
        response = OAuthSourceFlowManager(
            source,
            request,
            userinfo["sub"],
            {"info": userinfo},
            {"oauth_userinfo": userinfo},
        ).get_flow()
        self.assertEqual(response.status_code, 302)
        request.session.save()

    def finish_flow(self, flow: Flow) -> HttpResponse:
        """Run the resumed flow to its end, as the flow interface does after the callback"""
        url = self.executor_url(flow, "code=foo&state=bar")
        response = self.client.get(url)
        # Each stage that completes without a challenge redirects to the executor again
        for _ in range(10):
            if response.status_code != 302:  # noqa: PLR2004
                break
            self.assertEqual(response.url, url)
            response = self.client.get(url)
        return response

    def test_source_other_flow(self):
        """Test that the flow keeps its own `next` when another tab of the same browser starts
        another flow while the user is at the source"""
        source = self.create_oauth_source()
        user = create_test_user()
        flow, _, _, login_url = self.run_to_source_redirect(source, "next=%2Fa%2F", user)
        self.login(login_url)
        self.start_other_flow("next=%2Fb%2F")

        self.return_from_oauth_source(source, user)
        self.assertStageRedirects(self.finish_flow(flow), "/a/")

    def test_source_add_user(self):
        """Test that a source login started from "Add user" returns to its tab's flow and adds
        the source's user to the browser, keeping the current login"""
        source = self.create_oauth_source()
        current_user = create_test_user()
        other_user = create_test_user()
        flow = create_test_flow(FlowDesignation.AUTHENTICATION)
        FlowStageBinding.objects.create(
            target=flow,
            stage=SourceStage.objects.create(name=generate_id(), source=source),
            order=0,
        )
        FlowStageBinding.objects.create(
            target=flow,
            stage=UserLoginStage.objects.create(name=generate_id()),
            order=5,
        )
        create_test_brand(flow_authentication=flow, flow_user_switch=flow)
        self.client.force_login(current_user)
        first_session_key = self.client.session.session_key
        response = self.client.post(
            reverse("authentik_api:user-switch"), {"action": "add"}, format="json"
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(self.client.session[SESSION_KEY_ADD_USER])

        self.login(self.render_source_stage(flow, source, "next=%2Fa%2F"))
        self.start_other_flow("next=%2Fb%2F")
        token: FlowToken = self.client.session[SESSION_KEY_OVERRIDE_FLOW_TOKEN]
        self.assertTrue(token.plan.context[PLAN_CONTEXT_USER_SWITCH_ADD_USER])

        self.return_from_oauth_source(source, other_user, current_user)
        self.assertNotIn(SESSION_KEY_ADD_USER, self.client.session)
        plan = self.get_flow_plan()
        self.assertTrue(plan.context[PLAN_CONTEXT_USER_SWITCH_ADD_USER])
        self.assertEqual(plan.context[PLAN_CONTEXT_PENDING_USER], other_user)
        self.assertStageRedirects(self.finish_flow(flow), "/a/")
        self.assertNotEqual(self.client.session.session_key, first_session_key)
        self.assertTrue(Session.objects.filter(session_key=first_session_key).exists())
        self.assertEqual(
            self.client.get(reverse("authentik_api:user-me")).json()["user"]["pk"],
            other_user.pk,
        )
        self.assertTrue(
            UserOAuthSourceConnection.objects.filter(source=source, user=other_user).exists()
        )
        self.assertFalse(
            UserOAuthSourceConnection.objects.filter(source=source, user=current_user).exists()
        )

    def test_source_same_flow_other_tab(self):
        """Test that the flow keeps the `next` of the tab that started the source's login when
        another tab of the same browser reaches the Source Stage of the same flow and doesn't
        start it"""
        source = self.create_oauth_source()
        user = create_test_user()
        flow, _, _, login_url = self.run_to_source_redirect(source, "next=%2Fa%2F", user)
        self.render_source_stage(flow, source, "next=%2Fb%2F")
        self.login(login_url)

        self.return_from_oauth_source(source, user)
        self.assertStageRedirects(self.finish_flow(flow), "/a/")

    def test_source_same_flow_other_tab_after_login(self):
        """Test that another tab reaching the Source Stage of the same flow after the user
        started the source's login doesn't change where the flow ends, and that the other
        tab's resume token is deleted when the flow resumes"""
        source = self.create_oauth_source()
        user = create_test_user()
        flow, _, flow_token, login_url = self.run_to_source_redirect(source, "next=%2Fa%2F", user)
        self.login(login_url)
        self.render_source_stage(flow, source, "next=%2Fb%2F")
        self.assertEqual(self.client.session[SESSION_KEY_OVERRIDE_FLOW_TOKEN].pk, flow_token.pk)
        other_tokens = [
            entry["token"]
            for entry in self.get_pending_source_flows().values()
            if entry["token"] != flow_token.pk
        ]
        self.assertEqual(len(other_tokens), 1)

        self.return_from_oauth_source(source, user)
        self.assertStageRedirects(self.finish_flow(flow), "/a/")
        self.assertFalse(FlowToken.objects.filter(pk__in=other_tokens).exists())
        session = self.client.session
        self.assertNotIn(SESSION_KEY_SOURCE_FLOW_PENDING, session)
        self.assertNotIn(SESSION_KEY_OVERRIDE_FLOW_TOKEN, session)

    def test_source_same_flow_two_logins(self):
        """Test that when two tabs of the same flow start the source's login, the flow ends at
        the `next` of the tab that started the last one, which is the one that can complete"""
        source = self.create_oauth_source()
        user = create_test_user()
        flow, _, _, login_url = self.run_to_source_redirect(source, "next=%2Fa%2F", user)
        self.login(login_url)
        self.login(self.render_source_stage(flow, source, "next=%2Fb%2F"))
        self.start_other_flow("next=%2Fx%2F")

        self.return_from_oauth_source(source, user)
        self.assertStageRedirects(self.finish_flow(flow), "/b/")

    def test_source_retry(self):
        """Test that when the user opens their destination again, which continues the flow,
        and starts the source's login again, the flow ends at the new destination"""
        source = self.create_oauth_source()
        user = create_test_user()
        flow, _, _, login_url = self.run_to_source_redirect(source, "next=%2Fa%2F", user)
        self.login(login_url)
        self.login(self.render_source_stage(flow, source, "next=%2Fc%2F"))
        self.start_other_flow("next=%2Fx%2F")

        self.return_from_oauth_source(source, user)
        self.assertStageRedirects(self.finish_flow(flow), "/c/")

    def test_source_no_next(self):
        """Test that a flow without a `next` ends at the flow executor's default"""
        source = self.create_oauth_source()
        user = create_test_user()
        flow, _, _, login_url = self.run_to_source_redirect(source, None, user)
        self.login(login_url)
        self.start_other_flow("next=%2Fb%2F")

        self.return_from_oauth_source(source, user)
        self.assertStageRedirects(self.finish_flow(flow), reverse("authentik_core:root-redirect"))

    def test_source_unsafe_next(self):
        """Test that a flow with a `next` that points to another site ends at the flow
        executor's default"""
        source = self.create_oauth_source()
        for next_url in ("https://evil.example/", "http:/evil.example", "///evil", "/\\evil"):
            with self.subTest(next_url=next_url):
                self.client.logout()
                user = create_test_user()
                flow, _, flow_token, login_url = self.run_to_source_redirect(
                    source, urlencode({"next": next_url}), user
                )
                self.assertEqual(
                    flow_token.plan.context[PLAN_CONTEXT_REDIRECT], "authentik_core:root-redirect"
                )
                self.login(login_url)

                self.return_from_oauth_source(source, user)
                self.assertStageRedirects(
                    self.finish_flow(flow), reverse("authentik_core:root-redirect")
                )

    def test_source_keeps_plan_redirect(self):
        """Test that the Source Stage keeps a redirect that the plan had before it, for example
        from a policy"""
        source = self.create_oauth_source()
        user = create_test_user()
        flow, _, _, _ = self.run_to_source_redirect(source, "next=%2Fa%2F", user)
        plan = self.get_flow_plan()
        plan.context[PLAN_CONTEXT_REDIRECT] = "/policy/"
        self.set_flow_plan(plan)
        self.login(self.render_source_stage(flow, source, "next=%2Fb%2F"))

        self.return_from_oauth_source(source, user)
        self.assertStageRedirects(self.finish_flow(flow), "/policy/")

    def test_source_unknown_pending_flow(self):
        """Test that a login with an ID that isn't one of the session's pending flows, such as
        one from another session, returns to the flow the Source Stage last set"""
        source = self.create_oauth_source()
        user = create_test_user()
        client = self.client
        self.client = self.client_class()
        _, _, _, other_login_url = self.run_to_source_redirect(source, "next=%2Fb%2F")
        self.client = client

        flow, _, flow_token, login_url = self.run_to_source_redirect(source, "next=%2Fa%2F", user)
        self.login(f"{urlparse(login_url).path}?{urlencode({QS_SOURCE_FLOW: generate_id()})}")
        self.assertEqual(self.client.session[SESSION_KEY_OVERRIDE_FLOW_TOKEN].pk, flow_token.pk)
        self.login(other_login_url)
        self.assertEqual(self.client.session[SESSION_KEY_OVERRIDE_FLOW_TOKEN].pk, flow_token.pk)
        self.start_other_flow("next=%2Fx%2F")

        self.return_from_oauth_source(source, user)
        self.assertStageRedirects(self.finish_flow(flow), "/a/")

    def test_source_saml_login(self):
        """Test that the SAML source's login view selects the tab's pending flow"""
        self.source.sso_url = "https://idp.example/sso"
        self.source.save()
        flow, _, flow_token, _ = self.run_to_source_redirect(query="next=%2Fa%2F")
        login_url = self.render_source_stage(flow, self.source, "next=%2Fb%2F")
        self.assertEqual(self.client.session[SESSION_KEY_OVERRIDE_FLOW_TOKEN].pk, flow_token.pk)
        response = self.client.get(login_url)
        self.assertEqual(response.status_code, 302)
        token: FlowToken = self.client.session[SESSION_KEY_OVERRIDE_FLOW_TOKEN]
        self.assertNotEqual(token.pk, flow_token.pk)
        self.assertEqual(token.plan.context[PLAN_CONTEXT_REDIRECT], "/b/")

    def test_source_untagged_login(self):
        """Test that a source without a login view, whose login the Source Stage can't tag,
        returns to the flow of the last tab that reached the Source Stage"""
        source = PlexSource.objects.create(
            name=generate_id(), slug=generate_id(), plex_token=generate_id()
        )
        flow, _, flow_token, _ = self.run_to_source_redirect(source, "next=%2Fa%2F")
        response = self.client.get(self.executor_url(flow, "next=%2Fb%2F"))
        self.assertStageResponse(response, flow, component="ak-source-plex")
        token: FlowToken = self.client.session[SESSION_KEY_OVERRIDE_FLOW_TOKEN]
        self.assertNotEqual(token.pk, flow_token.pk)
        self.assertEqual(token.plan.context[PLAN_CONTEXT_REDIRECT], "/b/")
        self.assertNotIn(SESSION_KEY_SOURCE_FLOW_PENDING, self.client.session)

    def test_source_pending_flows_limit(self):
        """Test that the session keeps a limited number of pending flows, and deletes the
        resume tokens of those it drops"""
        source = self.create_oauth_source()
        flow, _, flow_token, login_url = self.run_to_source_redirect(source, "next=%2Fa%2F")
        for index in range(SOURCE_FLOW_PENDING_MAX):
            self.render_source_stage(flow, source, f"next=%2F{index}%2F")
        pending = self.get_pending_source_flows()
        self.assertEqual(len(pending), SOURCE_FLOW_PENDING_MAX)
        self.assertNotIn(flow_token.pk, [entry["token"] for entry in pending.values()])
        self.assertFalse(FlowToken.objects.filter(pk=flow_token.pk).exists())
        # Its login is ignored, and the session returns to a flow that's still pending
        self.login(login_url)
        token: FlowToken = self.client.session[SESSION_KEY_OVERRIDE_FLOW_TOKEN]
        self.assertIn(token.pk, [entry["token"] for entry in pending.values()])

    def test_source_final_keeps_redirect(self):
        """Test that SourceStageFinal keeps the resumed flow's redirect instead of the one
        in the source's flow, which comes from the session's `next`"""
        flow, _, flow_token, _ = self.run_to_source_redirect(query="next=%2Fa%2F")
        # Hijack flow plan so we don't have to emulate the source
        session = self.client.session
        plan: FlowPlan = session[SESSION_KEY_PLAN]
        plan.insert_stage(in_memory_stage(SourceStageFinal), index=0)
        plan.context[PLAN_CONTEXT_IS_RESTORED] = flow_token
        plan.context[PLAN_CONTEXT_REDIRECT] = "/b/"
        session[SESSION_KEY_PLAN] = plan
        session.save()

        response = self.client.get(self.executor_url(flow))
        self.assertStageRedirects(
            response, reverse("authentik_core:if-flow", kwargs={"flow_slug": flow.slug})
        )
        self.assertEqual(self.get_flow_plan().context[PLAN_CONTEXT_REDIRECT], "/a/")
