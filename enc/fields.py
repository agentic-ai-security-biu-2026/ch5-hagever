"""The encrypted columns and the stored-value prefix. No dependencies: the gateway, datatools and enc-keys share it."""
PREFIX = "enc:v1:"
FIELDS = {"patients": ("national_id", "diagnosis", "medications"), "notes": ("text",)}
