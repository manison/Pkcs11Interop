/*
 *  Copyright 2012-2025 The Pkcs11Interop Project
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */

/*
 *  Written for the Pkcs11Interop project by:
 *  Jaroslav IMRICH <jimrich@jimrich.sk>
 */

using System;
using System.Runtime.InteropServices;

// Note: Code in this file is maintained manually.

namespace Net.Pkcs11Interop.Common
{
    /// <summary>
    /// Utility class that helps to manage unmanaged dynamic libraries
    /// </summary>
    public static class UnmanagedLibrary
    {
        /// <summary>
        /// Loads the dynamic library
        /// </summary>
        /// <param name='fileName'>Library filename</param>
        /// <returns>Dynamic library handle</returns>
        public static IntPtr Load(string fileName)
        {
            return NativeLibrary.Load(fileName);
        }

        /// <summary>
        /// Unloads the dynamic library
        /// </summary>
        /// <param name='libraryHandle'>Dynamic library handle</param>
        public static void Unload(IntPtr libraryHandle)
        {
            NativeLibrary.Free(libraryHandle);
        }

        /// <summary>
        /// Gets function pointer for specified unmanaged function
        /// </summary>
        /// <param name='libraryHandle'>Dynamic library handle</param>
        /// <param name='function'>Function name</param>
        /// <returns>The function pointer for specified unmanaged function</returns>
        public static IntPtr GetFunctionPointer(IntPtr libraryHandle, string function)
        {
            return NativeLibrary.GetExport(libraryHandle, function);
        }

        /// <summary>
        /// Gets function pointer for specified unmanaged function
        /// </summary>
        /// <param name='libraryHandle'>Dynamic library handle</param>
        /// <param name='function'>Function name</param>
        /// <param name='address'>Function address</param>
        /// <returns>The function pointer for specified unmanaged function</returns>
        public static bool TryGetFunctionPointer(IntPtr libraryHandle, string function, out IntPtr address)
        {
            return NativeLibrary.TryGetExport(libraryHandle, function, out address);
        }

        /// <summary>
        /// Converts function pointer to a delegate
        /// </summary>
        /// <typeparam name="T">Type of delegate</typeparam>
        /// <param name="functionPointer">Function pointer</param>
        /// <returns>Delegate</returns>
        public static T GetDelegateForFunctionPointer<T>(IntPtr functionPointer)
        {
            return (T)(object)Marshal.GetDelegateForFunctionPointer(functionPointer, typeof(T));
        }

        /// <summary>
        /// Gets delegate for specified unmanaged function
        /// </summary>
        /// <typeparam name="T">Type of delegate</typeparam>
        /// <param name="libraryHandle">Dynamic library handle</param>
        /// <param name="function">Function name</param>
        /// <returns>Delegate for specified unmanaged function</returns>
        public static T GetFunctionDelegate<T>(IntPtr libraryHandle, string function)
        {
            IntPtr functionPtr = GetFunctionPointer(libraryHandle, function);
            return GetDelegateForFunctionPointer<T>(functionPtr);
        }
    }
}