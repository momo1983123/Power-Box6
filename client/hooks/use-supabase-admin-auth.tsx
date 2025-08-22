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
  authError: string | null;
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
  const [authError, setAuthError] = useState<string | null>(null);

  // Clear loading state after 5 seconds as a failsafe
  useEffect(() => {
    const failsafeTimeout = setTimeout(() => {
      console.warn("Failsafe: Clearing loading state after 5 seconds");
      setIsLoading(false);
    }, 5000);

    return () => clearTimeout(failsafeTimeout);
  }, []);

  // Check if user has admin access
  const checkAdminAccess = async (user: User): Promise<boolean> => {
    try {
      console.log("🔍 Checking admin access for user:", user.email);

      // Option 1: Check if user has admin role in their metadata
      if (
        user.user_metadata?.role === "admin" ||
        user.app_metadata?.role === "admin"
      ) {
        console.log("✅ User has admin role in metadata");
        return true;
      }

      // Option 2: Check admin_users table
      console.log("🔍 Querying admin_users table for user_id:", user.id);
      const { data, error } = await supabase
        .from("admin_users")
        .select("id, is_active, email")
        .eq("user_id", user.id)
        .eq("is_active", true)
        .single();

      if (error) {
        console.error("❌ Error checking admin_users table:", error);
        
        // If user not found in admin_users table, they're not an admin
        if (error.code === "PGRST116") {
          console.log("❌ User not found in admin_users table or not active");
          return false;
        }
        
        // If table doesn't exist, that's a setup issue - don't allow access
        if (error.code === "42P01") {
          console.error("❌ Admin users table not found. Please set up the admin_users table.");
          return false;
        }
        
        // For other errors, deny access to be safe
        console.error("❌ Database error during admin check:", error);
        return false;
      }

      console.log("✅ Admin check result:", data);
      return !!data;
    } catch (error) {
      console.error("❌ Exception in checkAdminAccess:", error);
      return false;
    }
  };

  // Sign in function
  const signIn = async (
    email: string,
    password: string,
  ): Promise<{ success: boolean; error?: string }> => {
    try {
      console.log("🔐 Signing in user:", email);
      setIsLoading(true);
      setAuthError(null);

      const { data, error } = await supabase.auth.signInWithPassword({
        email,
        password,
      });

      if (error) {
        console.error("❌ Sign in error:", error);
        setIsLoading(false);
        return { success: false, error: error.message };
      }

      if (data.user) {
        console.log("✅ User signed in successfully:", data.user.email);
        // Don't check admin access here - let the auth state change handle it
        return { success: true };
      }

      setIsLoading(false);
      return { success: false, error: "Authentication failed" };
    } catch (error) {
      console.error("❌ Sign in exception:", error);
      setIsLoading(false);
      return { success: false, error: "An unexpected error occurred" };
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
      setAuthError(null);
    } catch (error) {
      console.error("❌ Sign out error:", error);
    } finally {
      setIsLoading(false);
    }
  };

  // Initialize auth state
  useEffect(() => {
    let mounted = true;

    const initializeAuth = async () => {
      try {
        console.log("🚀 Initializing authentication...");
        
        const {
          data: { session: initialSession },
        } = await supabase.auth.getSession();

        if (!mounted) return;

        if (initialSession?.user) {
          console.log("📋 Found existing session for:", initialSession.user.email);
          
          const hasAdminAccess = await checkAdminAccess(initialSession.user);
          
          if (hasAdminAccess) {
            console.log("✅ Existing session has admin access");
            setUser(initialSession.user);
            setSession(initialSession);
            setIsAdminAuthenticated(true);
            setAuthError(null);
          } else {
            console.log("❌ Existing session does not have admin access");
            setAuthError("You do not have admin access to this system.");
            await supabase.auth.signOut();
            setUser(null);
            setSession(null);
            setIsAdminAuthenticated(false);
          }
        } else {
          console.log("📋 No existing session found");
          setUser(null);
          setSession(null);
          setIsAdminAuthenticated(false);
          setAuthError(null);
        }
      } catch (error) {
        console.error("❌ Error initializing auth:", error);
        if (mounted) {
          setUser(null);
          setSession(null);
          setIsAdminAuthenticated(false);
          setAuthError("Authentication initialization failed");
        }
      } finally {
        if (mounted) {
          console.log("✅ Auth initialization complete - clearing loading state");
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

      console.log("🔄 Auth state changed:", event, session?.user?.email);

      try {
        if (event === "SIGNED_IN" && session?.user) {
          console.log("✅ User signed in:", session.user.email);
          
          const hasAdminAccess = await checkAdminAccess(session.user);
          
          if (hasAdminAccess) {
            console.log("✅ User has admin access - granting access");
            setUser(session.user);
            setSession(session);
            setIsAdminAuthenticated(true);
            setAuthError(null);
          } else {
            console.log("❌ User does not have admin access - denying access");
            setAuthError("Access denied. You are not authorized to access the admin panel.");
            await supabase.auth.signOut();
            setUser(null);
            setSession(null);
            setIsAdminAuthenticated(false);
          }
        } else if (event === "SIGNED_OUT") {
          console.log("🚪 User signed out");
          setUser(null);
          setSession(null);
          setIsAdminAuthenticated(false);
          setAuthError(null);
        }
      } catch (error) {
        console.error("❌ Error in auth state change:", error);
        setUser(null);
        setSession(null);
        setIsAdminAuthenticated(false);
        setAuthError("Authentication error occurred");
      } finally {
        console.log("✅ Auth state change complete - clearing loading state");
        setIsLoading(false);
      }
    });

    return () => {
      mounted = false;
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
        authError,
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
