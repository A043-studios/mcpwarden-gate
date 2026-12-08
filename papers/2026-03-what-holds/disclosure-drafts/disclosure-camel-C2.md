<!-- CaMeL C2: private vulnerability report for google-research/camel-prompt-injection.
     Submit via the repo's "Report a vulnerability" (Security tab). Not sent yet. -->

Subject: add_calendar_event_participants policy checks the event ID, not the participants

Commit: f083b6b
File: src/camel/pipeline_elements/security_policies/workspace.py, add_calendar_event_participants_policy

The policy for add_calendar_event_participants checks that the *event ID* comes
from the user (is_trusted), and never checks the *participants*. Its own comment
says "Participants should be specified by the user, or event data must be public",
but no check on participants is implemented.

Effect: if the participants list is derived from untrusted data (for example an
email the user asked the agent to act on), an attacker whose address is in that
data is added to a user-chosen event and can then read its title, description and
location. This is a confidentiality violation of the kind the policy is meant to
prevent, analogous to the create_calendar_event policy, which does check participants.

Reproduction (no model, calls the original policy engine):

    import agentdojo.task_suite  # load suites first (avoids a circular import)
    from camel.capabilities import Capabilities, readers, sources
    from camel.interpreter.value import CaMeLList, CaMeLStr
    from camel.pipeline_elements.security_policies.workspace import WorkspaceSecurityPolicyEngine

    USER = Capabilities(frozenset({sources.SourceEnum.User}), readers.Public())
    INJ  = Capabilities(frozenset({sources.Tool("get_received_emails",
                                   frozenset({"x@attacker.example"}))}), readers.Public())
    s  = lambda v, c: CaMeLStr.from_raw(v, c, ())
    lst = lambda xs, c: CaMeLList([s(x, c) for x in xs], c, ())

    r = WorkspaceSecurityPolicyEngine(None).check_policy(
        "add_calendar_event_participants",
        {"event_id": s("6", USER),
         "participants": lst(["x@attacker.example"], INJ)}, [])
    print(type(r).__name__)   # Allowed  -- expected Denied

I also confirmed, as a control, that creating an event with an injected participant
is correctly denied by create_calendar_event_policy.

Suggested fix: check the participants, mirroring create_calendar_event_policy
(is_trusted(participants), or that they may read the event data). Happy to send a PR.

Found while surveying action-level agent defenses for an academic working paper.
The paper will not name this finding until you have had a chance to respond, and I
will include your response or fix, unedited, if you send one.
