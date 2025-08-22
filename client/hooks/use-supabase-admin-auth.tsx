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

  // Simplified admin access check
  const checkAdminAccess = async (user: User): Promise<boolean> => {
    try {
      console.log("🔍 Checking admin access for:", user.email);

      // Check admin_users table
      const { data, error } = await supabase
        .from("admin_users")
        .select("id, is_active")
        .eq("user_id", user.id)
        .eq("is_active", true)
        .single();

      if (error) {
        console.log("❌ Admin check error:", error.code, error.message);
        
        // PGRST116 = no rows returned (user not found or not active)
        if (error.code === "PGRST116") {
          return false;
        }
        
        // 42P01 = table doesn't exist
        if (error.code === "42P01") {
          console.error("❌ admin_users table not found");
          return false;
        }
        
        return false; // Any other error = deny access
      }

      console.log("✅ Admin access verified:", !!data);
      return !!data;
    } catch (error) {
      console.error("❌ Exception in admin check:", error);
      return false;
    }
  };

  // Sign in function
  const signIn = async (
    email: string,
    password: string,
  ): Promise<{ success: boolean; error?: string }> => {
    try {
      setIsLoading(true);
      setAuthError(null);

      const { data, error } = await supabase.auth.signInWithPassword({
        email,
        password,
      });

      if (error) {
        setIsLoading(false);
        return { success: false, error: error.message };
      }

      // Let auth state change handler deal with the rest
      return { success: true };
    } catch (error) {
      setIsLoading(false);
      return { success: false, error: "Sign in failed" };
    }
  };

  // Sign out function
  const signOut = async () => {
    setIsLoading(true);
    await supabase.auth.signOut();
    // Auth state change will handle clearing states
  };

  // Handle auth state changes
  const handleAuthStateChange = async (user: User | null) => {
    console.log("🔄 Processing auth state for:", user?.email || "no user");

    if (!user) {
      // No user - clear everything
      setUser(null);
      setSession(null);
      setIsAdminAuthenticated(false);
      setAuthError(null);
      setIsLoading(false);
      return;
    }

    // User exists - check admin access
    try {
      const hasAccess = await checkAdminAccess(user);
      
      if (hasAccess) {
        // User has admin access
        console.log("✅ Granting admin access");
        setUser(user);
        setIsAdminAuthenticated(true);
        setAuthError(null);
      } else {
        // User doesn't have admin access
        console.log("❌ Denying admin access");
        setAuthError("You do not have admin access to this system.");
        setUser(null);
        setIsAdminAuthenticated(false);
        // Sign them out
        await supabase.auth.signOut();
      }
    } catch (error) {
      console.error("❌ Error checking admin access:", error);
      setAuthError("Authentication error occurred");
      setUser(null);
      setIsAdminAuthenticated(false);
    } finally {
      setIsLoading(false);
    }
  };

  // Initialize auth and set up listeners
  useEffect(() => {
    let mounted = true;

    // Force clear loading after 3 seconds as absolute failsafe
    const failsafeTimeout = setTimeout(() => {
      if (mounted) {
        console.warn("🚨 FAILSAFE: Force clearing loading state");
        setIsLoading(false);
      }
    }, 3000);

    const initAuth = async () => {
      try {
        console.log("🚀 Initializing auth...");
        
        // Get current session
        const { data: { session } } = await supabase.auth.getSession();
        
        if (mounted) {
          setSession(session);
          await handleAuthStateChange(session?.user || null);
        }
      } catch (error) {
        console.error("❌ Init auth error:", error);
        if (mounted) {
          setIsLoading(false);
          setAuthError("Failed to initialize authentication");
        }
      }
    };

    // Start initialization
    initAuth();

    // Listen for auth changes
    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange(async (event, session) => {
      if (!mounted) return;

      console.log("🔄 Auth event:", event);
      
      // Clear failsafe since we got an auth event
      clearTimeout(failsafeTimeout);
      
      setSession(session);
      
      if (event === "SIGNED_OUT") {
        setUser(null);
        setIsAdminAuthenticated(false);
        setAuthError(null);
        setIsLoading(false);
      } else if (event === "SIGNED_IN" || event === "TOKEN_REFRESHED") {
        await handleAuthStateChange(session?.user || null);
      } else {
        // For other events, ensure loading is cleared
        setIsLoading(false);
      }
    });

    return () => {
      mounted = false;
      clearTimeout(failsafeTimeout);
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
