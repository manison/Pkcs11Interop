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
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;

namespace Net.Pkcs11Interop.Common;

internal static class ThrowHelper
{
    [StackTraceHidden]
    public static void ThrowIfFunctionNotSupported([DoesNotReturnIf(true)] bool functionPointerIsNull, string functionName)
    {
        if (functionPointerIsNull)
        {
            throw new NotSupportedException($"PKCS#11 library does not support {functionName} function.");
        }
    }
}
