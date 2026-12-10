"""Writes the input cases for scanner/testdata/golden.json (outputs are then
filled by adapter-golden.ts from the TS reference). Run from the repo root."""

import json
import re

src = open("tests/testerarmy/support/scanners.ts").read()
cases = []

# Scanner fixtures are evaluated by the TS script; here we embed them via a
# marker the TS side does not need: keep raw TS fixtures out and instead use
# the same documents the Go test uses.
go_test = open("internal/app/importsexchange/scanner/adapters_test.go").read()
for m in re.finditer(r'^\t"(\w+)":\s+`([^`]*)`(?:\s*\+\s*\n\s*"\\n" \+ `([^`]*)`)?,', go_test, re.M):
    source = m.group(2) + ("\n" + m.group(3) if m.group(3) else "")
    cases.append({"adapter": m.group(1), "source": source})

extra = [
    ("csv", 'id,title,severity,host,description,port,cvss,protocol\n"a,1","Quoted ""title""",HIGH,https://x.test:8443/p,"multi\nline",443,7.5,tcp\r\n,,,,\n2,Second,,host.test:22,,abc,-1,'),
    ("csv", "name,risk\nOnly name,3"),
    ("csv", "Title\n\nX\n"),
    ("json", '[{"name":"Arr","severity":4,"port":8080.0,"cvss":"9.8","references":["a",1,null,""," b "],"asset":"[::1]:80"}]'),
    ("json", '{"vulnerabilities":[{"alert":"V","riskcode":2,"id":12,"host":"2001:DB8::1"}]}'),
    ("json", '{"alerts":[{"title":"  spaced  ","pluginId":0,"url":"ftp://Files.Example.COM/x","port":"1e3","cvssScore":true}]}'),
    ("json", '[["not","object"]]'),
    ("json", '{"findings":[{"title":"Big","port":1e21,"cvss":0.000001}]}'),
    ("json", '{"findings":[{"title":"Unicode é ☃ 𝄞","severity":"MODERATE","host":"bücher.example"}]}'),
    ("nuclei", '[{"template-id":"x","info":{"name":"N1","reference":"https://r"},"ip":"10.1.1.1","port":443}]'),
    ("nuclei", '{"results":[{"template_id":"y","name":"N2","matched-at":"http://m.test:81/a","info":{"cvss-score":"5.3"}}]}'),
    ("nuclei", '{"name":"single","references":["r1"],"extracted-results":["a","b"]}'),
    ("sarif", '{"runs":[{"results":[{"guid":"g1","message":{"text":"msg only"},"logicalLocations":[{"fullyQualifiedName":"A.B"}]},{"level":"warning"}]}]}'),
    ("trivy", '{"Results":[{"TargetName":"img","Vulnerabilities":[{"PkgID":"p@1","PkgName":"p"}]},{"Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"lib"}],"Misconfigurations":[{"Message":"m"}]}]}'),
    ("grype", '{"matches":[{"vulnerability":{"dataSource":"ds","cvss":[{"metrics":{"baseScore":7.1}}]},"artifact":{"version":"2"}},{"artifact":{}}]}'),
    ("nikto", '<niktoscan><scandetails sitename="https://site.test/"><item><id>5</id><namelink>Link only</namelink><uri>/x</uri></item><item id="6"><description>' + "D" * 250 + '</description></item></scandetails></niktoscan>'),
    ("nmap", '<nmaprun><host><hostname>h.test</hostname><ports><port protocol="udp" portid="53"><state state="open"/></port><port protocol="tcp" portid="80"><state state="closed"/></port></ports></host></nmaprun>'),
    ("nessus", '<NessusClientData_v2><ReportHost name="n.test"><ReportItem port="0" protocol="tcp" pluginID="5" pluginName=""><risk_factor>Medium</risk_factor><cvss_base_score>5.0</cvss_base_score><see_also>https://a &amp; b</see_also><see_also><![CDATA[x]]></see_also></ReportItem></ReportHost></NessusClientData_v2>'),
    ("zap", '<OWASPZAPReport><site><alertitem><pluginid>10</pluginid><alert>Xml alert</alert><riskdesc>High (Medium)</riskdesc><uri>https://z.test/q?a=1</uri><desc>&lt;p&gt;d&lt;/p&gt;</desc></alertitem></site></OWASPZAPReport>'),
    ("zap", '{"site":[{"@host":"h.zap","alerts":[{"name":"by name","riskdesc":"Low (Low)"}]}]}'),
    ("wpscan", '{"target":"wp2.test","version":{"vulnerabilities":[{"to_s":"Core vuln","references":{"url":["https://u"],"wpvulndb":"123"}}]},"plugins":{"akismet":{"vulnerabilities":[{"id":"7","severity":"high"}]}},"themes":{"t":{"vulnerabilities":{}}}}'),
    ("testssl", '{"findings":[{"id":"","finding":"only finding","host":"t.test"},{"severity":"LOW"},{"id":"x","fqdn":"f.test/","port":"8443"}]}'),
    ("prowler", '{"findings":[{"status":"pass","CheckTitle":"skip"},{"check_title":"lower","severity":"critical","Remediation":"plain text","AccountId":"123"},{"Status":"FAIL","FindingUniqueId":"u","Remediation":{"Code":"x"}}]}'),
    ("scoutsuite", '{"services":{"iam":{"findings":{"f1":{"level":"warningish"},"f2":{"description":"d2","level":"high"},"f3":{}}},"s3":{}}}'),
    ("bloodhound", '{"data":[{"ObjectIdentifier":"S-1-5","kind":"User"},{"label":"L"},{"id":"no name"}]}'),
    ("dradis", '[{"name":"D1","risk":"2","affected_asset":"da.test:443","recommendation":"r","cvss":"x"}]'),
    ("sysreptor", '{"findings":[{"title":"S","externalId":"e"}]}'),
    ("json", "null"),
    ("trivy", "null"),
    ("sarif", '{"runs":[{"results":null}]}'),
    ("json", '{"findings":{}}'),
    ("nuclei", "\n\n"),
]
for adapter, source in extra:
    cases.append({"adapter": adapter, "source": source})
json.dump(cases, open("internal/app/importsexchange/scanner/testdata/golden.json", "w"), indent=1)
print(len(cases))
