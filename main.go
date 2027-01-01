package main

import (
	"errors"
	"fmt"
	"os"
)

func execute(args []string) error {
	if len(args) == 1 && args[0] == "version" {
		fmt.Println(version)
		return nil
	}
	if len(args) == 2 && args[0] == "validate" {
		b, e := readLimit(args[1], maxConfig)
		if e != nil {
			return errors.New("input")
		}
		p, e := parse(b)
		if e != nil {
			return e
		}
		fmt.Printf("PASS v%d rules=%d groups=%d sets=%d devices=%d matches=%d\n", p.Config.Version, len(p.Config.Rules), len(p.Config.Groups), len(p.Sets), len(p.Config.Devices), len(p.Matches))
		return nil
	}
	return routerCommand(args)
}
func main() {
	if e := execute(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "XT12 Enhanced:", e)
		os.Exit(1)
	}
}
