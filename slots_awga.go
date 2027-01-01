//go:build tunlab && !ovpnlab && !vlesslab

package main

// Only an isolated guest build has a sixth, fixed, externally owned TUN.
const labDevice = "awga"
const labTable = "awga"
