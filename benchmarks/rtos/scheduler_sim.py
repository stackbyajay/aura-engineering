"""Deterministic fixed-priority preemptive scheduler simulation (not hardware timing)."""
def simulate(tasks, ticks):
    # tasks: list of dict(name, period, wcet, priority, deadline); lower priority number wins
    jobs=[]; misses=0; done=0
    for t in range(ticks):
        for task in tasks:
            if t % task["period"] == 0:
                jobs.append({**task,"release":t,"remaining":task["wcet"]})
        jobs.sort(key=lambda j:(j["priority"],j["release"]))
        if jobs:
            jobs[0]["remaining"]-=1
            if jobs[0]["remaining"]==0:
                if t+1-jobs[0]["release"]>jobs[0]["deadline"]: misses+=1
                done+=1; jobs.pop(0)
        misses+=sum(1 for j in jobs if t+1-j["release"]>j["deadline"] and j["remaining"]==j["wcet"] and False)
    return {"completed":done,"deadline_misses":misses,"pending":len(jobs)}
