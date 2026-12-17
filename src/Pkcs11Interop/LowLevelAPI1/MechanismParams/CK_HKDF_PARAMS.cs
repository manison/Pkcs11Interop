/*
 *  Copyright 2026 The Pkcs11Interop Project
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
 *  manison
 */

using System;
using System.Runtime.InteropServices;

// Note: Code in this file is maintained manually.

namespace Net.Pkcs11Interop.LowLevelAPI1.MechanismParams
{
    /// <summary>
    /// Structure that provides and returns parameters for the CKM_HKDF mechanism
    /// </summary>
    [StructLayout(LayoutKind.Sequential, Pack = 1, CharSet = CharSet.Unicode)]
    public struct CK_HKDF_PARAMS
    {
        /// <summary>
        /// Execute the extract portion of HKDF
        /// </summary>
        [MarshalAs(UnmanagedType.U1)]
        public bool Extract;

        /// <summary>
        /// Execute the expand portion of HKDF
        /// </summary>
        [MarshalAs(UnmanagedType.U1)]
        public bool Expand;

        /// <summary>
        /// Base hash used for the HMAC in the underlying HKDF operation
        /// </summary>
        public CULong HashMechanism;

        /// <summary>
        /// Specifies how the salt for the extract portion of the KDF is supplied (one of CKF_HKDF_SALT_xxx value)
        /// </summary>
        public CULong SaltType;

        /// <summary>
        /// Pointer to the salt
        /// </summary>
        public IntPtr Salt;

        /// <summary>
        /// Length of the salt
        /// </summary>
        public CULong SaltLen;

        /// <summary>
        /// Object handle to the salt key
        /// </summary>
        public CULong SaltKey;

        /// <summary>
        /// Pointer to the info string for the expand stage
        /// </summary>
        public IntPtr Info;

        /// <summary>
        /// Length of the info string for the expand stage
        /// </summary>
        public CULong InfoLen;
    }
}
