//go:build !tunlab

package main

// Only an isolated guest build has a sixth, fixed, externally owned TUN.
const labDevice = ""
const labTable = ""
