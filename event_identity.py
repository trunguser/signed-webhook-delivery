"""Shared event identity contract for receipt and delivery boundaries."""

MAX_EVENT_ID_LENGTH = 128
EVENT_ID_CHARACTERS = frozenset(
    "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)


def validate_event_id(event_id):
    if (
        not isinstance(event_id, str)
        or not event_id
        or len(event_id) > MAX_EVENT_ID_LENGTH
        or any(character not in EVENT_ID_CHARACTERS for character in event_id)
    ):
        raise ValueError("event id must be a 1-128 character HTTP token")
    return event_id
