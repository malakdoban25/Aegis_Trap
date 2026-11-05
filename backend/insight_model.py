"""
The model slot of the insight pipeline (Phase 5.7 plugs the fine-tuned GGUF in here).

predict(command) gets one raw command line and returns the model's answer
(JSON text or dict), or None when there is no model. Whatever it returns is
checked by insight_schema.validate(); anything invalid becomes the fallback.

MODEL_ID names the model in the cache, so a new model never reuses an old
model's answers. None = no model: every command stays "pending".
"""

MODEL_ID = None


def predict(command):
    return None
