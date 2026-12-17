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

using System.Runtime.InteropServices;

// Note: Code in this file is maintained manually.

namespace Net.Pkcs11Interop.LowLevelAPI1.MechanismParams
{
    /// <summary>
    /// Parameters for CKM_CONCATENATE_BASE_AND_KEY key derivation mechanism (and possibly other mechanisms requiring CK_OBJECT_HANDLE parameter)
    /// </summary>
    /// <remarks>
    /// This is artificial structure not defined by PKCS#11 specification. It is here only to support existing mechanism parameters structure marshaling infrastructure.
    /// </remarks>
    [StructLayout(LayoutKind.Sequential, Pack = 1, CharSet = CharSet.Unicode)]
    internal struct CK_OBJECT_HANDLE_PARAMS
    {
        /// <summary>
        /// Specifies object handle parameter
        /// </summary>
        public CULong ObjectHandle;
    }
}
