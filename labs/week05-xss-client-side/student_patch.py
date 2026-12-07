"""Week 5 student patch: output encoding + CSRF token check."""
import hmac
import html

EXPECTED_SESSION = "abc123"


def render_name(value):
    """Encode untrusted text for an HTML text context."""
    return html.escape(str(value), quote=True)


def render_comment(value):
    """Encode a stored comment before it is written into the page."""
    return html.escape(str(value), quote=True)


def allow_post(session, submitted_token, expected_token):
    """Allow a POST only with a valid session AND a matching, non-empty CSRF token."""
    if session is None or not hmac.compare_digest(
            str(session).encode(), EXPECTED_SESSION.encode()):
        return False
    if not submitted_token or not expected_token:
        return False
    return hmac.compare_digest(str(submitted_token).encode(), str(expected_token).encode())