package cmd

import (
	"fmt"
	"os"
)

var verbosity int

func logInfo(format string, v ...interface{}) {
	if verbosity >= 1 {
		fmt.Printf("[INFO] "+format+"\n", v...)
	}
}

func logDebug(format string, v ...interface{}) {
	if verbosity >= 2 {
		fmt.Printf("[DEBUG] "+format+"\n", v...)
	}
}

func logError(err error, format string, v ...interface{}) {
	fmt.Printf("[ERROR] "+format+"\n", v...)
	fmt.Printf("[ERROR] %v\n", err)
	os.Exit(1)
}

func logErrorMessage(format string, v ...interface{}) {
	fmt.Printf("[ERROR] "+format+"\n", v...)
	os.Exit(1)
}
