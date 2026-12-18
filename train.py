import argparse
import copy
import json
from pathlib import Path
import random
import torch
from torch.utils.data import DataLoader, TensorDataset
from siem.model import AttentionLSTM, encode, FEATURE_VERSION
from siem.synthetic import dataset

ROOT = Path(__file__).resolve().parent


def tensors(samples, length):
    features = [encode(e, length) for e, _, _ in samples]
    return TensorDataset(*(torch.stack(x) for x in zip(*features)),
                         torch.tensor([label for _, label, _ in samples], dtype=torch.float32))


@torch.inference_mode()
def evaluate(model, loader, loss_fn):
    model.eval()
    scores, labels, total = [], [], 0
    for cats, nums, mask, y in loader:
        logits, _ = model(cats, nums, mask)
        total += loss_fn(logits, y).item()*len(y)
        scores.extend(torch.sigmoid(logits).tolist())
        labels.extend(y.int().tolist())
    return total/len(labels), scores, labels


def metrics(scores, labels, threshold):
    tp = sum(p >= threshold and y == 1 for p, y in zip(scores, labels))
    tn = sum(p < threshold and y == 0 for p, y in zip(scores, labels))
    fp = sum(p >= threshold and y == 0 for p, y in zip(scores, labels))
    fn = sum(p < threshold and y == 1 for p, y in zip(scores, labels))
    precision = tp/max(1, tp+fp)
    recall = tp/max(1, tp+fn)
    return dict(tp=tp, tn=tn, fp=fp, fn=fn, precision=precision, recall=recall,
                f1=2*precision*recall/max(1e-9, precision+recall),
                false_alert_share=fp/max(1, tp+fp), false_positive_rate=fp/max(1, fp+tn))


def train(args):
    torch.manual_seed(args.seed)
    random.seed(args.seed)
    torch.set_num_threads(2)
    train_data = dataset(args.samples, args.seed, 2024, 1, args.length)
    val_data = dataset(240, args.seed+1, 2024, 7, args.length)
    test_data = dataset(320, args.seed+2, 2025, 1, args.length)
    train_ds = tensors(train_data, args.length)
    val_ds = tensors(val_data, args.length)
    test_ds = tensors(test_data, args.length)
    train_loader = DataLoader(train_ds, batch_size=64, shuffle=True,
                              generator=torch.Generator().manual_seed(args.seed))
    val_loader = DataLoader(val_ds, batch_size=64)
    test_loader = DataLoader(test_ds, batch_size=64)
    positives = sum(y for _, y, _ in train_data)
    loss_fn = torch.nn.BCEWithLogitsLoss(pos_weight=torch.tensor((len(train_data)-positives)/positives))
    model = AttentionLSTM(args.hidden)
    optimizer = torch.optim.AdamW(model.parameters(), lr=.003, weight_decay=.0001)
    best, best_loss, stale, history = None, float("inf"), 0, []
    for epoch in range(1, args.epochs+1):
        model.train()
        loss_sum = 0
        for cats, nums, mask, y in train_loader:
            optimizer.zero_grad()
            logits, _ = model(cats, nums, mask)
            loss = loss_fn(logits, y)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            loss_sum += loss.item()*len(y)
        loss, scores, labels = evaluate(model, val_loader, loss_fn)
        row = dict(epoch=epoch, train_loss=loss_sum/len(train_ds), val_loss=loss,
                   val_f1=metrics(scores, labels, .5)["f1"])
        history.append(row)
        print(f"Epoch {epoch:02d}: train={row['train_loss']:.4f} val={loss:.4f} F1={row['val_f1']:.3f}", flush=True)
        if loss < best_loss - .0005:
            best, best_loss, stale = copy.deepcopy(model.state_dict()), loss, 0
        else:
            stale += 1
            if stale >= 5:
                break
    model.load_state_dict(best)
    _, val_scores, val_labels = evaluate(model, val_loader, loss_fn)
    threshold = max([i/100 for i in range(40, 81, 5)],
                    key=lambda t: (metrics(val_scores,val_labels,t)["f1"], t))
    critical = max(.90, threshold+.05)
    _, scores, labels = evaluate(model, test_loader, loss_fn)
    test_metrics = metrics(scores, labels, threshold)
    scenario_recall = {}
    for name in sorted({kind for _, _, kind in test_data} - {"normal"}):
        result = [p >= threshold for p, (_, _, kind) in zip(scores, test_data) if kind == name]
        scenario_recall[name] = sum(result)/len(result)
    report = dict(seed=args.seed, window_size=args.length, hidden=args.hidden,
                  sizes={"train":len(train_ds),"validation":len(val_ds),"test":len(test_ds)},
                  periods={"train":"2024-01–2024-04", "validation":"2024-07", "test":"2025-01"},
                  warning_threshold=threshold, incident_threshold=critical,
                  validation=metrics(val_scores,val_labels,threshold), test=test_metrics,
                  scenario_recall=scenario_recall, history=history,
                  limitation="Синтетические данные; оценка не доказывает качество на реальных журналах.")
    target = Path(args.output)
    target.parent.mkdir(parents=True, exist_ok=True)
    torch.save(dict(weights=best, hidden=args.hidden, feature_version=FEATURE_VERSION,
                    window_size=args.length, warning_threshold=threshold, incident_threshold=critical), target)
    target.with_name("training_metrics.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"test":test_metrics,"scenario_recall":scenario_recall,"threshold":threshold}, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", type=int, default=1000)
    parser.add_argument("--epochs", type=int, default=35)
    parser.add_argument("--length", type=int, default=32)
    parser.add_argument("--hidden", type=int, default=24)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", default=str(ROOT/"artifacts"/"model.pt"))
    train(parser.parse_args())
