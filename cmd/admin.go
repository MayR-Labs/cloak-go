package cmd

import (
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/MayR-Labs/cloak-go/internal/vault"
)

// ---- users ----

var userCmd = &cobra.Command{
	Use:     "user",
	Aliases: []string{"users"},
	Short:   "Manage vault users (admins)",
}

var userAddAdmin bool

var userAddCmd = &cobra.Command{
	Use:   "add <username>",
	Short: "Create a user (you'll set their initial password; they change it with `cloak passwd`)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		if !s.IsAdmin {
			return fmt.Errorf("%w: only admins can add users", vault.ErrForbidden)
		}
		pw, err := newPassword(fmt.Sprintf("🔑 Initial password for %s: ", args[0]))
		if err != nil {
			return err
		}
		u, err := s.AddUser(args[0], pw, userAddAdmin)
		if err != nil {
			return err
		}
		role := "user"
		if u.IsAdmin {
			role = "admin"
		}
		success("Created %s %q. Give them access with `cloak access grant %s`.", role, u.Username, u.Username)
		return nil
	},
}

var userListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List users",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		users, err := s.Users()
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "USERNAME\tADMIN\tCREATED")
		for _, u := range users {
			admin := ""
			if u.IsAdmin {
				admin = "yes"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", u.Username, admin, u.CreatedAt.Local().Format("2006-01-02"))
		}
		return w.Flush()
	},
}

var userRemoveCmd = &cobra.Command{
	Use:     "remove <username>",
	Aliases: []string{"rm"},
	Short:   "Delete a user and their access",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		ok, err := confirm(fmt.Sprintf("Delete user %s? Their access to every project is removed.", args[0]), false)
		if err != nil || !ok {
			return err
		}
		if err := s.RemoveUser(args[0]); err != nil {
			return err
		}
		success("Removed %s. Rotate project keys they had with `cloak access rotate -p <project>`.", args[0])
		return nil
	},
}

var passwdCmd = &cobra.Command{
	Use:   "passwd",
	Short: "Change your password",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		v, err := openVault()
		if err != nil {
			return err
		}
		defer v.Close()
		info("Confirm your current password first")
		s, _, err := login(v) // always ask, never use the cached unlock
		if err != nil {
			return err
		}
		defer s.Close()
		pw, err := newPassword(fmt.Sprintf("🔑 New password (min %d characters): ", vault.MinPasswordLength))
		if err != nil {
			return err
		}
		if err := s.ChangePassword(pw); err != nil {
			return err
		}
		success("Password changed for %s", s.Username)
		return nil
	},
}

// ---- access ----

var accessCmd = &cobra.Command{
	Use:   "access",
	Short: "Manage who can access the current project (owners)",
}

var accessListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List project members",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		ctx, err := currentProject(s)
		if err != nil {
			return err
		}
		members, err := s.Members(ctx.p)
		if err != nil {
			return err
		}
		info("👥 %s (key v%d)", ctx.p.Name, ctx.p.KeyVersion)
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "USER\tROLE\tSINCE")
		for _, m := range members {
			fmt.Fprintf(w, "%s\t%s\t%s\n", m.Username, m.Role, m.Since.Local().Format("2006-01-02"))
		}
		return w.Flush()
	},
}

var grantRole string

var accessGrantCmd = &cobra.Command{
	Use:   "grant <username>",
	Short: "Give a user access, or change their role",
	Long: `Roles:
  viewer  read values, cloak run, export
  editor  viewer + set, unset, import
  owner   editor + manage access, rotate the key, delete the project`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		role, err := vault.ParseRole(grantRole)
		if err != nil {
			return err
		}
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		ctx, err := currentProject(s)
		if err != nil {
			return err
		}
		if err := s.Grant(ctx.p, args[0], role); err != nil {
			return err
		}
		success("%s is now %s of %s", args[0], role, ctx.p.Name)
		return nil
	},
}

var accessRevokeCmd = &cobra.Command{
	Use:   "revoke <username>",
	Short: "Remove a user's access (rotates the project key)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		ctx, err := currentProject(s)
		if err != nil {
			return err
		}
		if err := s.Revoke(ctx.p, args[0]); err != nil {
			return err
		}
		success("Revoked %s's access to %s and rotated the project key", args[0], ctx.p.Name)
		warn("They could read every value until now: rotate important secrets at their source.")
		return nil
	},
}

var accessRotateCmd = &cobra.Command{
	Use:   "rotate",
	Short: "Generate a new project key and re-encrypt every value",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		ctx, err := currentProject(s)
		if err != nil {
			return err
		}
		if err := s.RotateKey(ctx.p); err != nil {
			return err
		}
		success("Rotated %s to key v%d", ctx.p.Name, ctx.p.KeyVersion)
		return nil
	},
}

// ---- projects ----

var projectCmd = &cobra.Command{
	Use:     "project",
	Aliases: []string{"projects"},
	Short:   "List, rename and delete projects",
}

var projectListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List the projects you can access",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		projects, err := s.Projects()
		if err != nil {
			return err
		}
		if len(projects) == 0 {
			plain("No projects yet. Run `cloak init` in a project directory.")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tSLUG\tROLE\tENVIRONMENTS\tID")
		for i := range projects {
			p := &projects[i]
			envs, _ := s.Environments(p)
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", p.Name, p.Slug, p.Role, strings.Join(envs, ","), p.ID)
		}
		return w.Flush()
	},
}

var projectRenameCmd = &cobra.Command{
	Use:   "rename <new name>",
	Short: "Rename the current project (the slug and id stay the same)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		ctx, err := currentProject(s)
		if err != nil {
			return err
		}
		if err := s.RenameProject(ctx.p, args[0]); err != nil {
			return err
		}
		if ctx.cfg != nil {
			ctx.cfg.Name = ctx.p.Name
			if err := ctx.cfg.Save(ctx.cfg.Dir); err != nil {
				return err
			}
		}
		success("Renamed to %s", ctx.p.Name)
		return nil
	},
}

var projectDeleteCmd = &cobra.Command{
	Use:   "delete",
	Short: "Delete the current project and all its values from your vault",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		ctx, err := currentProject(s)
		if err != nil {
			return err
		}
		ok, err := confirm(fmt.Sprintf("Permanently delete %s and every value in it? This can't be undone.", ctx.p.Name), false)
		if err != nil || !ok {
			return err
		}
		if err := s.DeleteProject(ctx.p); err != nil {
			return err
		}
		success("Deleted %s (.cloak.yaml files pointing at it are left as they are)", ctx.p.Name)
		return nil
	},
}

var envListCmd = &cobra.Command{
	Use:   "envs",
	Short: "List the current project's environments",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		ctx, err := currentProject(s)
		if err != nil {
			return err
		}
		envs, err := s.Environments(ctx.p)
		if err != nil {
			return err
		}
		for _, e := range envs {
			marker := "  "
			if e == ctx.env {
				marker = "* "
			}
			keys, _ := s.Keys(ctx.p, e)
			fmt.Printf("%s%s (%d keys)\n", marker, e, len(keys))
		}
		if len(envs) == 0 {
			plain("No environments yet; `cloak set` creates one.")
		}
		return nil
	},
}

// ---- audit ----

var (
	auditLimit int
	auditAll   bool
)

var auditCmd = &cobra.Command{
	Use:   "audit",
	Short: "Show who read or changed what, and when",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		s, done, err := openSession()
		if err != nil {
			return err
		}
		defer done()
		projectID := ""
		if !auditAll {
			if ctx, err := currentProject(s); err == nil {
				projectID = ctx.p.ID
				info("📜 Audit log for %s (--all for everything you can see)", ctx.p.Name)
			}
		}
		entries, err := s.AuditLog(auditLimit, projectID)
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "WHEN\tWHO\tACTION\tPROJECT\tENV\tKEY\tDETAIL")
		for _, e := range entries {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", e.At.Local().Format("2006-01-02 15:04:05"),
				e.Username, e.Action, e.Project, e.Environment, e.Key, e.Detail)
		}
		return w.Flush()
	},
}

func init() {
	rootCmd.AddCommand(userCmd, passwdCmd, accessCmd, projectCmd, envListCmd, auditCmd)
	userCmd.AddCommand(userAddCmd, userListCmd, userRemoveCmd)
	userAddCmd.Flags().BoolVar(&userAddAdmin, "admin", false, "make the user an admin")
	accessCmd.AddCommand(accessListCmd, accessGrantCmd, accessRevokeCmd, accessRotateCmd)
	accessGrantCmd.Flags().StringVarP(&grantRole, "role", "r", "viewer", "owner, editor or viewer")
	projectCmd.AddCommand(projectListCmd, projectRenameCmd, projectDeleteCmd)
	auditCmd.Flags().IntVarP(&auditLimit, "limit", "n", 50, "number of entries")
	auditCmd.Flags().BoolVar(&auditAll, "all", false, "every project you can see, not just the current one")
}
