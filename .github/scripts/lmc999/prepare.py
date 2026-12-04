"""Extract only reviewed upstream function definitions; never run script's main."""
import re, sys
from pathlib import Path
source = Path(sys.argv[1]).read_text(encoding='utf8')
names = ['command_exists','gen_uuid','WebTest_OpenAI','WebTest_Gemini','WebTest_Claude',
 'MediaUnlockTest_PrimeVideo','MediaUnlockTest_ViuCom','MediaUnlockTest_Dazn',
 'MediaUnlockTest_BilibiliHKMCTW','MediaUnlockTest_AbemaTV','MediaUnlockTest_HamiVideo',
 'MediaUnlockTest_4GTV','MediaUnlockTest_KKTV','MediaUnlockTest_ParamountPlus',
 'MediaUnlockTest_PeacockTV','MediaUnlockTest_HotStar','MediaUnlockTest_unext',
 'MediaUnlockTest_LineTVTW']
head = '\n'.join(line for line in source.splitlines() if re.match(r'^UA_(BROWSER|ANDROID|SEC_CH_UA)=',line))+'\n'
assert head.count('\n') == 3
for name in names:
    pattern = r'^(?:function\s+)?'+re.escape(name)+r'\(\)\s*\{\n.*?^\}'
    matches = re.findall(pattern,source,re.M|re.S)
    assert len(matches)==1, name
    body = matches[0]
    assert not re.search(r'\b(?:wget|eval|source|nslookup|dig|python|perl)\b|\b(?:bash|sh)\s+<', body), name
    head += '\n'+body+'\n'
Path(sys.argv[2]).write_text(head,encoding='utf8')
print('Extracted',len(names),'reviewed functions; no top-level script actions copied')
