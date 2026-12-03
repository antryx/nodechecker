from pathlib import Path
import shutil,sys
root=Path(sys.argv[1]);here=Path(__file__).resolve().parent
# CDP requires an empty array rather than null when guest cookies are empty.
p=root/'internal/scan/region.go';s=p.read_text();old='\tvar out []Cookie\n';new='\tout := []Cookie{}\n';assert s.count(old)==1;s=s.replace(old,new);p.write_text(s)
shutil.copy(here/'gemini_adapter.go',root/'internal/scan/guest_comparison.go')
(root/'guest-comparison').mkdir();shutil.copy(here/'gemini_main.go',root/'guest-comparison/main.go')
