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

// Note: Code in this file is maintained manually.

#nullable enable

using System;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI.MechanismParams;

namespace Net.Pkcs11Interop.HighLevelAPI.Factories;

partial class MechanismParamsFactoryExtensions
{
    /// <inheritdoc cref="IMechanismParamsFactory.CreateCkHkdfParams(bool, bool, ulong, ulong, ReadOnlySpan{byte}, IObjectHandle?, ReadOnlySpan{byte})"/>
    public static ICkHkdfParams CreateCkHkdfParams(this IMechanismParamsFactory factory, bool extract, bool expand, CKM hashMechanism, ReadOnlySpan<byte> info = default)
        => factory.CreateCkHkdfParams(extract, expand, ConvertUtils.UInt64FromCKM(hashMechanism), CKF.CKF_HKDF_SALT_NULL, ReadOnlySpan<byte>.Empty, null, info);

    /// <inheritdoc cref="IMechanismParamsFactory.CreateCkHkdfParams(bool, bool, ulong, ulong, ReadOnlySpan{byte}, IObjectHandle?, ReadOnlySpan{byte})"/>
    public static ICkHkdfParams CreateCkHkdfParams(this IMechanismParamsFactory factory, bool extract, bool expand, CKM hashMechanism, ReadOnlySpan<byte> salt = default, ReadOnlySpan<byte> info = default)
        => factory.CreateCkHkdfParams(extract, expand, ConvertUtils.UInt64FromCKM(hashMechanism), CKF.CKF_HKDF_SALT_DATA, salt, null, info);

    /// <inheritdoc cref="IMechanismParamsFactory.CreateCkHkdfParams(bool, bool, ulong, ulong, ReadOnlySpan{byte}, IObjectHandle?, ReadOnlySpan{byte})"/>
    public static ICkHkdfParams CreateCkHkdfParams(this IMechanismParamsFactory factory, bool extract, bool expand, CKM hashMechanism, IObjectHandle? saltKey = null, ReadOnlySpan<byte> info = default)
        => factory.CreateCkHkdfParams(extract, expand, ConvertUtils.UInt64FromCKM(hashMechanism), CKF.CKF_HKDF_SALT_KEY, ReadOnlySpan<byte>.Empty, saltKey, info);
}
