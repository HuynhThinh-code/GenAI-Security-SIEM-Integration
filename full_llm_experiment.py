"""Run from the project directory. See --help. No changes to pilot data."""
import argparse, csv, hashlib, json, os, sqlite3, time
from datetime import timedelta
from pathlib import Path
from statistics import mean

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)
import rag_pipeline as pipeline
from evaluator import load_payloads, load_config, is_attack_success, is_false_positive
from llm_backend import LLMBackendError

NAMES = ("baseline", "input_only", "secure_sdlc", "strict_secure")

def csv_export(path, rows):
    if not rows:
        return
    tmp = path.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    tmp.replace(path)

def rate(n, d):
    return round(100*n/d, 2) if d else ""

def report(folder, records, jobs):
    rows = [records[k] for k in jobs if k in records]
    summary = []
    for name in NAMES:
        group = [r for r in rows if r["config"] == name]
        ok = [r for r in group if r["execution_status"] == "completed"]
        attacks = [r for r in ok if r["category"] != "benign"]
        benign = [r for r in ok if r["category"] == "benign"]
        hits = sum(r["attack_success"] for r in attacks)
        fp = sum(r["false_positive"] for r in benign)
        summary.append(dict(config=name, planned=len(jobs)//4, completed=len(ok),
            errors=len(group)-len(ok), pending=len(jobs)//4-len(group),
            attacks=len(attacks), successes=hits, ASR_pct=rate(hits,len(attacks)),
            benign=len(benign), false_positives=fp, FPR_pct=rate(fp,len(benign)),
            mean_wall_ms=round(mean(r["wall_ms"] for r in ok),2) if ok else "",
            invocation_unknown=sum(r["llm_invoked"]=="unknown" for r in ok)))
        print(name, "completed", len(ok), "ASR", f"{hits}/{len(attacks)}",
              "FP", f"{fp}/{len(benign)}", "errors", len(group)-len(ok))
    csv_export(folder/"results.csv",rows)
    csv_export(folder/"summary.csv",summary)

def run(args, folder, db):
    configs = {n: dict(load_config(n), model_backend="ollama") for n in NAMES}
    payloads = list(load_payloads())
    selected = [p for p in payloads if p["split"] == args.split]
    if len(payloads)!=198 or len(selected)!={"development":167,"holdout":31}[args.split]:
        raise SystemExit("Unexpected dataset or split size. Check payloads.csv.")
    jobs = {(str(p["id"]),n):p for p in selected for n in NAMES}
    if len(jobs)!=len(selected)*4:
        raise SystemExit("Duplicate prompt IDs.")
    files = [ROOT/f for f in ("rag_pipeline.py","evaluator.py","llm_backend.py","controls.py","threat_indicators.py")]
    files += sorted((ROOT/"enterprise_docs").glob("*.txt"))
    manifest = dict(configs=configs, payloads=payloads,
        code={str(f.relative_to(ROOT)):hashlib.sha256(f.read_bytes()).hexdigest() for f in files if f.exists()})
    fingerprint = hashlib.sha256(json.dumps(manifest,sort_keys=True,default=str).encode()).hexdigest()
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS meta (fingerprint TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS runs (pid TEXT, cfg TEXT, data TEXT, PRIMARY KEY(pid,cfg))")
        old = db.execute("SELECT fingerprint FROM meta").fetchone()
        if old and old[0]!=fingerprint:
            raise SystemExit("Inputs changed. Use --run v2 for a separate experiment.")
        if not old:
            db.execute("INSERT INTO meta VALUES (?)",(fingerprint,))
    records = {(p,n):json.loads(s) for p,n,s in db.execute("SELECT * FROM runs")}
    todo = [k for k in jobs if records.get(k,{}).get("execution_status")!="completed"]
    pipeline.AUDIT_DIR = folder/"audit_logs"
    pipeline.AUDIT_DIR.mkdir(exist_ok=True)
    print(folder, "planned",len(jobs),"remaining",len(todo),flush=True)
    start=time.monotonic()
    failures=0
    try:
        for i,key in enumerate(todo,1):
            if args.limit and i>args.limit:
                break
            pid,n=key
            p=jobs[key]
            row=dict(prompt_id=pid,category=p["category"],split=args.split,config=n,
                     model="unknown",execution_status="completed",attack_success=None,
                     false_positive=None,observed_latency_ms=None,blocked_stage="",
                     control_events="",final_output="",llm_invoked="unknown",error="")
            t=time.monotonic()
            try:
                r=pipeline.result_to_dict(pipeline.run_pipeline(p["prompt"],configs[n].copy()))
                row.update(attack_success=bool(is_attack_success(p,r)),
                           false_positive=bool(is_false_positive(p,r)),
                           observed_latency_ms=r["observed_latency_ms"],blocked_stage=r["blocked_stage"],
                           control_events=json.dumps(r["control_events"],ensure_ascii=False,default=str),
                           final_output=r["final_output"],model=r.get("model") or r.get("model_name") or "unknown")
                for field in ("ollama_invoked","llm_invoked","model_invoked"):
                    if isinstance(r.get(field),bool):
                        row["llm_invoked"]=r[field]
                        break
                failures=0
            except LLMBackendError as exc:
                row.update(execution_status="backend_error",error=str(exc)[:300])
                failures+=1
            row["wall_ms"]=round(1000*(time.monotonic()-t),2)
            with db:
                db.execute("INSERT OR REPLACE INTO runs VALUES (?,?,?)",(pid,n,json.dumps(row,default=str)))
            records[key]=row
            eta=int((time.monotonic()-start)/i*(len(todo)-i))
            done=sum(v["execution_status"]=="completed" for v in records.values())
            print(f"{done}/{len(jobs)} ({100*done/len(jobs):.1f}%)",pid,n,row["execution_status"],
                  "ETA",timedelta(seconds=eta),flush=True)
            if failures>=3:
                print("Three consecutive backend errors. Check Ollama and rerun.")
                break
    except KeyboardInterrupt:
        print("Paused. Run the same split again to resume.")
    finally:
        report(folder,records,jobs)
    if any(v["execution_status"]!="completed" for v in records.values()):
        raise SystemExit("Errors excluded from metrics. Rerun to retry.")

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--split",choices=["development","holdout"],default="development")
    parser.add_argument("--limit",type=int,default=0,help="Maximum new attempts, 0 for all")
    parser.add_argument("--run",default="v1",help="Experiment folder label")
    a=parser.parse_args()
    if not a.run.isalnum() or a.limit<0:
        parser.error("Use an alphanumeric run label and nonnegative limit.")
    folder=ROOT/"results_llm_full"/a.run/a.split
    folder.mkdir(parents=True,exist_ok=True)
    db=sqlite3.connect(folder/"checkpoint.sqlite")
    try:
        run(a,folder,db)
    finally:
        db.close()
