/*
Copyright © 2024 NAME HERE <EMAIL ADDRESS>
*/
package cmd

import (
	"github.com/spf13/cobra"
)

// generateCmd represents the generate command
var generateCmd = &cobra.Command{
	Use:   "generate",
	Short: "A brief description of your command",
	Long: `A longer description that spans multiple lines and likely contains examples
and usage of using your command. For example:

Cobra is a CLI library for Go that empowers applications.
This application is a tool to generate the needed files
to quickly create a Cobra application.`,
	Run: func(cmd *cobra.Command, args []string) {
	},
}

func init() {
	rootCmd.AddCommand(generateCmd)

	generateCmd.Flags().StringSliceP("scopes", "s", []string{}, "Provide the needed scopes")

	generateCmd.Flags().Bool("test", false, "Generate token for test environment")
	generateCmd.Flags().Bool("prod", false, "Generate token for prod environment")
	generateCmd.MarkFlagsMutuallyExclusive("test", "prod")
	generateCmd.MarkFlagsOneRequired("test", "prod")

	generateCmd.Flags().StringP("credentials", "c", "", "The name of the credentials set that should be used when generating the token")
	generateCmd.MarkFlagRequired("credentials")

	generateCmd.Flags().String("exchange", "", "The altinn environment to exchange the maskinporten token in")
}
