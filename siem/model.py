from collections import Counter, deque
from datetime import datetime
from hashlib import blake2b
from math import pi, sin, cos, log1p
from pathlib import Path
import torch
from torch import nn
from .windows_events import CORE_EVENT_TYPES

FEATURE_VERSION = 1
CATEGORY_SIZES = [32, 64, 128, 64, 8]
EMBED_DIMS = [8, 5, 6, 8, 3]
NUMERIC_DIM = 10


def bucket(value, size):
    return 1 + int.from_bytes(blake2b(str(value).casefold().encode("utf-8"), digest_size=8).digest(),
                             "big") % (size - 1)


def process_name(value):
    return str(value or "-").replace("\\", "/").rsplit("/", 1)[-1].lower()


def encode(events, length):
    categories = torch.zeros((length, len(CATEGORY_SIZES)), dtype=torch.long)
    numeric = torch.zeros((length, NUMERIC_DIM), dtype=torch.float32)
    mask = torch.zeros(length, dtype=torch.bool)
    history = deque()
    counts = Counter()
    last_by_type = {}
    failures = Counter()
    last_login = {}
    previous_user = None
    for i, e in enumerate(events[:length]):
        dt = datetime.fromisoformat(e.timestamp)
        now = dt.timestamp()
        kind = e.event_type if e.event_type in CORE_EVENT_TYPES else "other"
        while history and now - history[0][0] > 300:
            _, old_type, old_key = history.popleft()
            counts[old_type] -= 1
            if old_type == "auth_failure":
                failures[old_key] -= 1
        key = (e.subject.casefold(), str(e.attributes.get("ip", "-")))
        history.append((now, kind, key))
        counts[kind] += 1
        if kind == "auth_failure":
            failures[key] += 1
        if kind == "auth_success":
            last_login[e.subject.casefold()] = now
        h = (dt.hour + dt.minute / 60) / 24 * 2 * pi
        w = dt.weekday() / 7 * 2 * pi
        delay = min(max(now - last_by_type.get(kind, now), 0), 3600)
        values = [kind, e.source, e.subject,
                  process_name(e.attributes.get("process", "-")), e.result]
        categories[i] = torch.tensor([bucket(v, s) for v, s in zip(values, CATEGORY_SIZES)])
        numeric[i] = torch.tensor([
            sin(h), cos(h), sin(w), cos(w), log1p(delay)/log1p(3600),
            min(counts[kind], 20)/20, min(failures[key], 10)/10,
            float(previous_user is not None and previous_user != e.subject and e.subject != "-"),
            float(kind == "privilege" and now-last_login.get(e.subject.casefold(), -1e12) <= 300),
            min(sum(v for v in failures.values()), 20)/20,
        ])
        previous_user = e.subject
        last_by_type[kind] = now
        mask[i] = True
    return categories, numeric, mask


class AttentionLSTM(nn.Module):
    def __init__(self, hidden=24):
        super().__init__()
        self.embeddings = nn.ModuleList(nn.Embedding(s, d, padding_idx=0)
                                        for s, d in zip(CATEGORY_SIZES, EMBED_DIMS))
        self.lstm = nn.LSTM(sum(EMBED_DIMS)+NUMERIC_DIM, hidden, batch_first=True,
                            bidirectional=True)
        self.attention = nn.Sequential(nn.Linear(hidden*2, hidden), nn.Tanh(), nn.Linear(hidden, 1))
        self.classifier = nn.Sequential(nn.Linear(hidden*2, hidden), nn.ReLU(), nn.Linear(hidden, 1))

    def forward(self, categorical, numeric, mask):
        joined = torch.cat([emb(categorical[:, :, i]) for i, emb in enumerate(self.embeddings)]
                           + [numeric], dim=-1)
        packed = nn.utils.rnn.pack_padded_sequence(joined, mask.sum(1).cpu(), batch_first=True,
                                                  enforce_sorted=False)
        output, _ = self.lstm(packed)
        output, _ = nn.utils.rnn.pad_packed_sequence(output, batch_first=True,
                                                    total_length=mask.shape[1])
        scores = self.attention(output).squeeze(-1).masked_fill(~mask, -1e9)
        weights = torch.softmax(scores, dim=1)
        pooled = (output * weights.unsqueeze(-1)).sum(1)
        return self.classifier(pooled).squeeze(-1), weights


def load_model(path):
    path = Path(path)
    checkpoint = torch.load(path, map_location="cpu", weights_only=True)
    if checkpoint["feature_version"] != FEATURE_VERSION:
        raise ValueError("Версия признаков модели несовместима")
    model = AttentionLSTM(checkpoint["hidden"])
    model.load_state_dict(checkpoint["weights"])
    model.eval()
    return model, checkpoint


def windows(events, length, step):
    if not events:
        return
    if len(events) <= length:
        yield events
        return
    starts = list(range(0, len(events)-length+1, step))
    last = len(events)-length
    if starts[-1] != last:
        starts.append(last)
    for start in starts:
        yield events[start:start+length]


@torch.inference_mode()
def predict(model, event_windows, length, batch_size=64):
    for start in range(0, len(event_windows), batch_size):
        batch = event_windows[start:start+batch_size]
        features = [encode(e, length) for e in batch]
        cats, numbers, masks = (torch.stack(x) for x in zip(*features))
        logits, attention = model(cats, numbers, masks)
        for e, p, weights in zip(batch, torch.sigmoid(logits).tolist(), attention.tolist()):
            yield p, weights[:len(e)]
