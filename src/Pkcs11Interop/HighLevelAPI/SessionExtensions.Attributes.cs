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
using System.Collections.Generic;
using Net.Pkcs11Interop.Common;

namespace Net.Pkcs11Interop.HighLevelAPI;

partial class SessionExtensions
{
    /// <summary>
    /// Obtains the value of a single attribute of an object
    /// </summary>
    /// <param name="session"><see cref="ISession"/></param>
    /// <param name="objectHandle">Handle of object whose attributes should be read</param>
    /// <param name="attribute">Attributes that should be read</param>
    /// <returns>Object attribute interpreted as the array of bytes</returns>
    public static byte[] GetAttributeValueAsByteArray(this ISession session, IObjectHandle objectHandle, CKA attribute)
    {
        var attributes = session.GetAttributeValue(objectHandle, [attribute]);
        try
        {
            return attributes[0].GetValueAsByteArray();
        }
        finally
        {
            DisposeCollection(attributes);
        }
    }

    /// <summary>
    /// Obtains the value of a single attribute of an object
    /// </summary>
    /// <param name="session"><see cref="ISession"/></param>
    /// <param name="objectHandle">Handle of object whose attributes should be read</param>
    /// <param name="attribute">Attributes that should be read</param>
    /// <returns>Object attribute interpreted as the string</returns>
    public static string GetAttributeValueAsString(this ISession session, IObjectHandle objectHandle, CKA attribute)
    {
        var attributes = session.GetAttributeValue(objectHandle, [attribute]);
        try
        {
            return attributes[0].GetValueAsString();
        }
        finally
        {
            DisposeCollection(attributes);
        }
    }

    /// <summary>
    /// Obtains the value of a single attribute of an object
    /// </summary>
    /// <param name="session"><see cref="ISession"/></param>
    /// <param name="objectHandle">Handle of object whose attributes should be read</param>
    /// <param name="attribute">Attributes that should be read</param>
    /// <returns>Object attribute interpreted as <see cref="UInt64"/></returns>
    public static ulong GetAttributeValueAsULong(this ISession session, IObjectHandle objectHandle, CKA attribute)
    {
        var attributes = session.GetAttributeValue(objectHandle, [attribute]);
        try
        {
            return attributes[0].GetValueAsULong();
        }
        finally
        {
            DisposeCollection(attributes);
        }
    }

    private static void DisposeCollection(List<IObjectAttribute> coll)
    {
        foreach (var a in coll)
        {
            a.Dispose();
        }
    }
}
