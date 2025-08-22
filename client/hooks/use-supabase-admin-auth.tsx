import {
  createContext,
  useContext,
  useEffect,
  useState,
  ReactNode,
} from "react";
import { supabase } from "@/lib/supabaseClient";
import type { User, Session } from "@supabase/supabase-js";

interface AdminAuthContextType {
  user: User | null;
  session: Session | null;
  isAdminAuthenticated: boolean;
  isLoading: boolean;
  signIn: (
    email: string,
    password: string,
  ) => Promise<{ success: boolean; error?: string }>;
  signOut: () => Promise<void>;
  checkAdminAccess: (user: User) => Promise<boolean>;
}

const AdminAuthContext = createContext<AdminAuthContextType | undefined>(
  undefined,
);

export function SupabaseAdminAuthProvider({
  children,
}: {
  children: ReactNode;
}) {
  const [user, setUser] = useState<User | null>(null);
  const [session, setSession] = useState<Session | null>(null);
  const [isAdminAuthenticated, setIsAdminAuthenticated] = useState(false);
  const [isLoading, setIsLoading] = useState(true);

  // Check if user has admin access
  const checkAdminAccess = async (user: User): Promise<boolean> => {
    try {
      console.log("Checking admin access for user:", user.email);

      // Option 1: Check if user has admin role in their metadata
      if (
        user.user_metadata?.role === "admin" ||
        user.app_metadata?.role === "admin"
      ) {
        console.log("User has admin role in metadata");
        return true;
      }

      // Option 2: Check admin_users table
      console.log("Querying admin_users table for user_id:", user.id);
      const { data, error } = await supabase
        .from("admin_users")
        .select("id, is_active, email")
        .eq("user_id", user.id)
        .eq("is_active", true)
        .single();

      if (error) {
        console.error("Error checking admin_users table:", error);

        // If table doesn't exist, that's a setup issue - don't allow access
        if (error.code === "42P01" || error.code === "PGRST116") {
          console.error("Admin users table not found. Please set up the admin_users table.");
          return false;
        }

        // If user not found in admin_users table, they're not an admin
        if (error.code === "PGRST020") {
          console.log("User not found in admin_users table or not active");
          return false;
        }

        // For other errors, deny access to be safe
        console.error("Database error during admin check:", error);
        return false;
      }

      console.log("Admin check result:", data);
      return !!data;
    } catch (error) {
      console.error("Exception in checkAdminAccess:", error);
      return false; // Deny access on any exception
    }
  };

  // Sign in function
  const signIn = async (
    email: string,
    password: string,
  ): Promise<{ success: boolean; error?: string }> => {
    try {
      setIsLoading(true);

      const { data, error } = await supabase.auth.signInWithPassword({
        email,
        password,
      });

      if (error) {
        return { success: false, error: error.message };
      }

      if (data.user) {
        console.log("User signed in successfully:", data.user.email);
        const hasAdminAccess = await checkAdminAccess(data.user);
        if (!hasAdminAccess) {
          console.log("User does not have admin access, signing out");
          await supabase.auth.signOut();
          return {
            success: false,
            error: "Access denied. You are not authorized to access the admin panel. Please contact your administrator to request admin access.",
          };
        }

        console.log("Admin access granted");
        setUser(data.user);
        setSession(data.session);
        setIsAdminAuthenticated(true);
        return { success: true };
      }

      return { success: false, error: "Authentication failed" };
    } catch (error) {
      console.error("Sign in error:", error);
      return { success: false, error: "An unexpected error occurred" };
    } finally {
      setIsLoading(false);
    }
  };

  // Sign out function
  const signOut = async () => {
    try {
      setIsLoading(true);
      await supabase.auth.signOut();
      setUser(null);
      setSession(null);
      setIsAdminAuthenticated(false);
    } catch (error) {
      console.error("Sign out error:", error);
    } finally {
      setIsLoading(false);
    }
  };

  // Initialize auth state
  useEffect(() => {
    let mounted = true;
    let timeoutId: NodeJS.Timeout;

    // Set a timeout to ensure loading state is cleared
    timeoutId = setTimeout(() => {
      if (mounted) {
        console.log("Auth initialization timeout - clearing loading state");
        setIsLoading(false);
      }
    }, 10000); // 10 second timeout

    // Get initial session
    const initializeAuth = async () => {
      try {
        console.log("Initializing authentication...");
        const {
          data: { session: initialSession },
        } = await supabase.auth.getSession();

        if (mounted) {
          if (initialSession?.user) {
            console.log("Found existing session for:", initialSession.user.email);
            const hasAdminAccess = await checkAdminAccess(initialSession.user);
            if (hasAdminAccess) {
              console.log("Existing session has admin access");
              setUser(initialSession.user);
              setSession(initialSession);
              setIsAdminAuthenticated(true);
            } else {
              console.log("Existing session does not have admin access, signing out");
              // User doesn't have admin access, sign them out
              await supabase.auth.signOut();
              setUser(null);
              setSession(null);
              setIsAdminAuthenticated(false);
            }
          } else {
            console.log("No existing session found");
          }
        }
      } catch (error) {
        console.error("Error initializing auth:", error);
        if (mounted) {
          setUser(null);
          setSession(null);
          setIsAdminAuthenticated(false);
        }
      } finally {
        // Always set loading to false to prevent infinite loading state
        if (mounted) {
          clearTimeout(timeoutId);
          setIsLoading(false);
        }
      }
    };

    initializeAuth();

    // Listen for auth changes
    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange(async (event, session) => {
      if (!mounted) return;

      console.log("Auth state changed:", event, session?.user?.email);

      try {
        if (event === "SIGNED_IN" && session?.user) {
          console.log("Auth state change - user signed in:", session.user.email);
          const hasAdminAccess = await checkAdminAccess(session.user);
          if (hasAdminAccess) {
            console.log("User has admin access");
            setUser(session.user);
            setSession(session);
            setIsAdminAuthenticated(true);
          } else {
            console.log("User does not have admin access, signing out");
            await supabase.auth.signOut();
            setUser(null);
            setSession(null);
            setIsAdminAuthenticated(false);
          }
        } else if (event === "SIGNED_OUT") {
          console.log("Auth state change - user signed out");
          setUser(null);
          setSession(null);
          setIsAdminAuthenticated(false);
        }
      } catch (error) {
        console.error("Error in auth state change:", error);
        // On error, clear auth state
        setUser(null);
        setSession(null);
        setIsAdminAuthenticated(false);
      } finally {
        // Always ensure loading state is updated
        setIsLoading(false);
      }
    });

    // Cleanup subscriptions
    return () => {
      mounted = false;
      clearTimeout(timeoutId);
      subscription.unsubscribe();
    };
  }, []);

  return (
    <AdminAuthContext.Provider
      value={{
        user,
        session,
        isAdminAuthenticated,
        isLoading,
        signIn,
        signOut,
        checkAdminAccess,
      }}
    >
      {children}
    </AdminAuthContext.Provider>
  );
}

export function useSupabaseAdminAuth() {
  const context = useContext(AdminAuthContext);
  if (context === undefined) {
    throw new Error(
      "useSupabaseAdminAuth must be used within a SupabaseAdminAuthProvider",
    );
  }
  return context;
}
