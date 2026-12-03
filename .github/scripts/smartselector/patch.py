from pathlib import Path
import shutil,sys
root=Path(sys.argv[1]);here=Path(__file__).resolve().parent
shutil.copy(here/'adapter.go',root/'internal/scan/comparison_adapter.go')
(root/'comparison').mkdir();shutil.copy(here/'main.go',root/'comparison/main.go')
