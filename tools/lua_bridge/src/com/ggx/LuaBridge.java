package com.ggx;

import luaj.LuaValue;
import luaj.ap;
import luaj.lib.VarArgFunction;

import java.io.FileInputStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

/**
 * Injected into GG's LuaJ Globals as __ggx_native_rpc(cmd).
 * The host package/Application class is discovered at runtime (not hardcoded),
 * then the existing static native slot nativeModule / nativeAgentCommand is
 * invoked reflectively with the original "HELPER <cmd>" argument convention.
 * No file mailbox and no HTTP are involved.
 */
public class LuaBridge extends VarArgFunction {
    private static Method sNative;
    private static boolean sResolved;
    private static String sError = "";

    private static String readProcessPackage() {
        FileInputStream in = null;
        try {
            byte[] buf = new byte[256];
            in = new FileInputStream("/proc/self/cmdline");
            int n = in.read(buf);
            if (n <= 0) return "";
            int z = 0;
            while (z < n && buf[z] != 0) z++;
            String s = new String(buf, 0, z, "UTF-8");
            int colon = s.indexOf(':');
            if (colon >= 0) s = s.substring(0, colon);
            return s;
        } catch (Throwable t) {
            return "";
        } finally {
            if (in != null) { try { in.close(); } catch (Throwable ignored) {} }
        }
    }

    private static void tryClass(String className) {
        if (sNative != null || className == null || className.isEmpty()) return;
        try {
            Class<?> cls = Class.forName(className, false, LuaBridge.class.getClassLoader());
            String[] methods = new String[] { "nativeModule", "nativeAgentCommand" };
            for (String name : methods) {
                try {
                    Method m = cls.getMethod(name, int.class, String.class);
                    if (!Modifier.isStatic(m.getModifiers())) continue;
                    try { m.setAccessible(true); } catch (Throwable ignored) {}
                    sNative = m;
                    return;
                } catch (Throwable ignoredMethod) {}
            }
        } catch (Throwable ignoredClass) {}
        if (sError.length() < 400) sError += " " + className + ":missing;";
    }

    private static synchronized void resolve() {
        if (sResolved) return;
        sResolved = true;
        String pkg = readProcessPackage();
        if (!pkg.isEmpty()) tryClass(pkg + ".Application");
        if (sNative == null) {
            /* Fallback for hosts whose Application subclass is not *.Application. */
            try {
                Class<?> at = Class.forName("android.app.ActivityThread");
                Object th = at.getMethod("currentActivityThread").invoke(null);
                Object app = th == null ? null : th.getClass().getMethod("getApplication").invoke(th);
                if (app != null) tryClass(app.getClass().getName());
            } catch (Throwable ignored) {}
        }
    }

    private static String callHost(String cmd) throws Exception {
        resolve();
        if (sNative == null) return "ERR:jni-resolve " + sError;
        String c = cmd == null ? "" : cmd;
        String arg;
        if (c.startsWith("@")) {
            /* Keep the timeout stamp before HELPER so the native RPC layer can
             * parse @<ms> first and still route the rest to the helper. */
            int sp = c.indexOf(' ');
            if (sp > 1) arg = c.substring(0, sp + 1) + "HELPER " + c.substring(sp + 1);
            else arg = "HELPER " + c;
        } else {
            arg = "HELPER " + c;
        }
        Object res = sNative.invoke(null, Integer.valueOf(0), arg);
        return res == null ? "" : String.valueOf(res);
    }

    @Override
    public ap a_(ap args) {
        String cmd;
        try {
            cmd = args.r(1);
        } catch (Throwable t) {
            return LuaValue.m("ERR:jni-arg " + t);
        }
        try {
            return LuaValue.m(callHost(cmd));
        } catch (Throwable t) {
            return LuaValue.m("ERR:jni " + t);
        }
    }
}
