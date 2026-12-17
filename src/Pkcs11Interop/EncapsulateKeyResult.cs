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
using System.ComponentModel;
using Net.Pkcs11Interop.HighLevelAPI;

namespace Net.Pkcs11Interop;

/// <summary>
/// Represents result of the KEM encapsulation operation.
/// </summary>
public readonly struct EncapsulateKeyResult
{
    /// <summary>
    /// Handle to the new key.
    /// </summary>
    public readonly IObjectHandle Key { get; }

    /// <summary>
    /// Ciphertext needed by decapsulate.
    /// </summary>
    public readonly ReadOnlyMemory<byte> CipherText { get; }

    /// <summary>
    /// Initializes encapsulation result.
    /// </summary>
    /// <param name="key">Handle to the new key.</param>
    /// <param name="cipherText">Ciphertext needed by decapsulate.</param>
    public EncapsulateKeyResult(IObjectHandle key, ReadOnlyMemory<byte> cipherText)
    {
        Key = key;
        CipherText = cipherText;
    }

    /// <summary>
    /// Deconstruct this structure into its two fields.
    /// </summary>
    /// <param name="key">The <see cref="Key"/> result</param>
    /// <param name="cipherText">The <see cref="CipherText"/> result</param>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public void Deconstruct(out IObjectHandle key, out ReadOnlyMemory<byte> cipherText)
    {
        key = Key;
        cipherText = CipherText;
    }
}
