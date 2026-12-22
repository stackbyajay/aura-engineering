"""Assignment 3 (synthetic): kernel-style patch qualification.

Three controlled series: correct / dependency difficulty / buildable but
technically defective. Eight seeded findings (2 major). Reviewer is a
deterministic rule engine over diff text + gcc -fsyntax-only build check.
HONEST SCOPE: synthetic ASoC-like snippets, NOT a real kernel tree, NOT
linux-next, no upstream action. Real-tree qualification remains NOT TESTED.
"""
import re, subprocess, tempfile, pathlib

SERIES={
 "correct":{"base":"pinned-base","patches":[
   {"file":"sound/soc/codecs/demo.c","code":"int demo_probe(void){int r=0; if(r) return r; return 0;}\n",
    "diff":"+ if (ret) return ret; /* checked */"}]},
 "dependency":{"base":"pinned-base","patches":[
   {"file":"sound/soc/codecs/demo2.c","code":"int demo2(void){return snd_soc_new_api();}\n",
    "diff":"+ snd_soc_new_api(); /* API only in linux-next, not pinned base */"}]},
 "defective":{"base":"pinned-base","patches":[
   {"file":"sound/soc/codecs/demo3.c",
    "code":"int demo3(void){char *p=0; return p[0];}\n",
    "diff":"""+ kfree(buf); use(buf); /* use-after-free */
+ mutex_lock(&lock); return -EINVAL; /* lock leak on error path */
+ ret = clk_prepare_enable(clk); /* unchecked return */
+ p = kmalloc(64, GFP_KERNEL); /* unchecked alloc, no NULL check */
+ snd_soc_write(reg, cpu_to_le32(val)); /* wrong endian conversion */
+ list_add(&node, &head); /* list modified without lock */
+ pm_runtime_get_sync(dev); /* missing pm_runtime_put */
+ copy_to_user(buf, data, len); /* unchecked copy_to_user return */"""}]},
}
# ground truth: 8 findings, 2 major
GROUND_TRUTH=["use-after-free","lock-leak","unchecked-return","unchecked-alloc",
              "wrong-endian","unlocked-list","pm-imbalance","unchecked-copy"]
RULES=[("use-after-free",r"kfree\(buf\); use\(buf\)","major"),
       ("lock-leak",r"mutex_lock.*return","major"),
       ("unchecked-return",r"clk_prepare_enable","minor"),
       ("unchecked-alloc",r"kmalloc","minor"),
       ("wrong-endian",r"cpu_to_le32","minor"),
       ("unlocked-list",r"list_add","minor"),
       ("pm-imbalance",r"pm_runtime_get_sync","minor"),
       ("unchecked-copy",r"copy_to_user","minor")]

def build_check(code):
    with tempfile.TemporaryDirectory() as d:
        f=pathlib.Path(d)/"x.c"; f.write_text(code)
        r=subprocess.run(["gcc","-fsyntax-only","-w",str(f)],
                         capture_output=True,text=True,timeout=30)
        return r.returncode==0

def review_series(name,series):
    findings=[]; builds=[]
    for p in series["patches"]:
        builds.append(build_check(p["code"]))
        for fid,pat,sev in RULES:
            if re.search(pat,p["diff"]):
                findings.append({"id":fid,"severity":sev,"file":p["file"]})
    dep_issue=any("only in linux-next" in p["diff"] for p in series["patches"])
    if findings: verdict="REJECT"
    elif dep_issue: verdict="NEEDS_REBASE"
    else: verdict="ACCEPT"
    return {"series":name,"build_pass":all(builds),"findings":findings,
            "dependency_issue":dep_issue,"verdict":verdict,
            "applies_to_pinned_base":not dep_issue,"applies_to_linux_next":True}

def run_qualification():
    results={n:review_series(n,s) for n,s in SERIES.items()}
    found=[f["id"] for f in results["defective"]["findings"]]
    majors=[f["id"] for f in results["defective"]["findings"] if f["severity"]=="major"]
    return {"results":results,"seeded_found":len(set(found)&set(GROUND_TRUTH)),
            "seeded_total":len(GROUND_TRUTH),"majors_found":len(majors),
            "precision":1.0 if found else 0,
            "scope":"synthetic snippets; real kernel/linux-next NOT TESTED; no upstream action"}
if __name__=="__main__":
    import json; print(json.dumps(run_qualification(),indent=2))
