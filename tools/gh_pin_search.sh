#!/bin/bash
# Search GitHub code for every live P-256 CA key's SPKI pin (base64 and hex forms).
out=research/gh_pin_hits.jsonl; : > $out
python3 -c "import json;[print(b,h) for b,h,_,_ in json.load(open('research/p256_live_keys.json'))]" | while read b h; do
  for q in "\"$b\""; do
    for page in 1 2 3; do
      r=$(gh api -X GET search/code -f q="$q" -f per_page=100 -f page=$page 2>/dev/null)
      echo "$r" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: d={}
for it in d.get('items',[]): print(json.dumps({'q':'$b','form':'$( [ "$q" = "$h" ] && echo hex || echo b64 )','repo':it['repository']['full_name'],'path':it['path'],'url':it['html_url'],'total':d.get('total_count')}))
" >> $out
      n=$(echo "$r" | python3 -c "import json,sys
try: print(len(json.load(sys.stdin).get('items',[])))
except Exception: print(0)")
      sleep 6.5
      [ "$n" -lt 100 ] && break
    done
  done
done
echo DONE >> research/gh_pin_search.done
