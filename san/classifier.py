"""Optional Prompt Guard 2 score (specs/06-SAN.md, section 5). It never blocks: it only raises the risk VAL sees.

Loaded once, from a directory baked into the `full` image (SAN_CLASSIFIER_DIR). `SAN_CLASSIFIER=off` skips it.
"""


class Classifier:
    def __init__(self, model_dir: str):
        from transformers import AutoModelForSequenceClassification, AutoTokenizer  # only in the full image
        import torch
        self.torch = torch
        self.tokenizer = AutoTokenizer.from_pretrained(model_dir, local_files_only=True)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_dir, local_files_only=True).eval()

    def score(self, text: str) -> float:
        """The highest malicious probability over overlapping 512-token chunks."""
        ids = self.tokenizer(text, add_special_tokens=False)["input_ids"] or [self.tokenizer.unk_token_id]
        best = 0.0
        for start in range(0, len(ids), 384):
            chunk = self.tokenizer.decode(ids[start:start + 510])
            enc = self.tokenizer(chunk, return_tensors="pt", truncation=True, max_length=512)
            with self.torch.no_grad():
                probs = self.torch.softmax(self.model(**enc).logits, dim=-1)[0]
            best = max(best, float(probs[-1]))
            if start + 510 >= len(ids):
                break
        return best


def load(env) -> Classifier | None:
    if env.get("SAN_CLASSIFIER", "off") != "on":
        return None
    return Classifier(env.get("SAN_CLASSIFIER_DIR", "/models/prompt-guard"))
