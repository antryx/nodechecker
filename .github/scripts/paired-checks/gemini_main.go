package main
import ("log";"os";"gemini-config-checker/internal/scan")
func main(){if len(os.Args)!=3 {log.Fatal("usage: guest-comparison manifest output")};if err:=scan.RunGuestComparison(os.Args[1],os.Args[2]);err!=nil{log.Fatal("guest browser comparison failed: ",err)}}
