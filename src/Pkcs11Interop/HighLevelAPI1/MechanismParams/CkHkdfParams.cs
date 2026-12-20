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
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;
using Net.Pkcs11Interop.HighLevelAPI.MechanismParams;
using Net.Pkcs11Interop.LowLevelAPI1.MechanismParams;

// Note: Code in this file is maintained manually.

#nullable enable

namespace Net.Pkcs11Interop.HighLevelAPI1.MechanismParams
{
    /// <summary>
    /// Parameters for CKM_HKDF key derivation mechanism
    /// </summary>
    public class CkHkdfParams : ICkHkdfParams
    {
        /// <summary>
        /// Flag indicating whether instance has been disposed
        /// </summary>
        private bool _disposed = false;

        /// <summary>
        /// Low level mechanism parameters
        /// </summary>
        private CK_HKDF_PARAMS _lowLevelStruct = new CK_HKDF_PARAMS();

        /// <summary>
        /// Initializes a new instance of the CkObjectHandleParams class.
        /// </summary>
        public CkHkdfParams(HkdfMode mode, ulong hashMechanism, ulong saltType, ReadOnlySpan<byte> salt, IObjectHandle? saltKey, ReadOnlySpan<byte> info)
        {
            switch (mode)
            {
                case HkdfMode.ExtractAndExpand:
                    _lowLevelStruct.Extract = true;
                    _lowLevelStruct.Expand = true;
                    break;
                case HkdfMode.ExtractOnly:
                    _lowLevelStruct.Extract = true;
                    _lowLevelStruct.Expand = false;
                    break;
                case HkdfMode.ExpandOnly:
                    _lowLevelStruct.Extract = false;
                    _lowLevelStruct.Expand = true;
                    break;
                default:
                    throw new ArgumentOutOfRangeException("Invalid HKDF mode specified.");
            }

            _lowLevelStruct.HashMechanism = ConvertUtils.CULongFromUInt64(hashMechanism);
            _lowLevelStruct.SaltType = ConvertUtils.CULongFromUInt64(saltType);
            _lowLevelStruct.Salt = 0;
            _lowLevelStruct.SaltLen = new CULong(0);
            _lowLevelStruct.SaltKey = new CULong(0);
            _lowLevelStruct.Info = 0;
            _lowLevelStruct.InfoLen = new CULong(0);

            if (!_lowLevelStruct.Extract && salt.Length > 0)
            {
                throw new ArgumentException("Salt is ignored when extract stage is skipped.");
            }

            if (!_lowLevelStruct.Expand && info.Length > 0)
            {
                throw new ArgumentException("Info is ignored when expand stage is skipped.");
            }

            switch (saltType)
            {
                case CKF.CKF_HKDF_SALT_NULL:
                    if (saltKey != null || salt.Length > 0)
                    {
                        throw new ArgumentException("Salt must not be specified when salt type is CKF_HKDF_SALT_NULL.");
                    }
                    break;
                case CKF.CKF_HKDF_SALT_DATA:
                    if (saltKey != null)
                    {
                        throw new ArgumentException("Salt key must not be provided when salt type is CKF_HKDF_SALT_DATA.");
                    }
                    break;
                case CKF.CKF_HKDF_SALT_KEY:
                    if (saltKey == null)
                    {
                        throw new ArgumentNullException(nameof(saltKey), "Salt key is required when salt type is CKF_HKDF_SALT_KEY.");
                    }
                    if (salt.Length > 0)
                    {
                        throw new ArgumentException("Salt must not be specified when salt type is CKF_HKDF_SALT_KEY", nameof(salt));
                    }
                    _lowLevelStruct.SaltKey = ConvertUtils.CULongFromUInt64(saltKey.ObjectId);
                    break;
                default:
                    throw new ArgumentOutOfRangeException("Salt type must be one of CKF_HKDF_SALT_NULL/DATA/KEY.");
            }

            if (salt.Length > 0)
            {
                _lowLevelStruct.Salt = UnmanagedMemory.Allocate(salt.Length);
                UnmanagedMemory.Write(_lowLevelStruct.Salt, salt);
                _lowLevelStruct.SaltLen = ConvertUtils.CULongFromInt32(salt.Length);
            }

            if (info.Length > 0)
            {
                _lowLevelStruct.Info = UnmanagedMemory.Allocate(info.Length);
                UnmanagedMemory.Write(_lowLevelStruct.Info, info);
                _lowLevelStruct.InfoLen = ConvertUtils.CULongFromInt32(info.Length);
            }
        }

        #region IMechanismParams

        /// <summary>
        /// Returns managed object that can be marshaled to an unmanaged block of memory
        /// </summary>
        /// <returns>A managed object holding the data to be marshaled. This object must be an instance of a formatted class.</returns>
        public object ToMarshalableStructure()
        {
            return _lowLevelStruct;
        }

        #endregion

        #region IDisposable

        /// <summary>
        /// Disposes object
        /// </summary>
        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// Disposes object
        /// </summary>
        /// <param name="disposing">Flag indicating whether managed resources should be disposed</param>
        protected virtual void Dispose(bool disposing)
        {
            if (!this._disposed)
            {
                if (disposing)
                {
                    // Dispose managed objects
                }

                // Dispose unmanaged objects
                UnmanagedMemory.Free(ref _lowLevelStruct.Salt);
                _lowLevelStruct.SaltLen = new CULong(0);
                UnmanagedMemory.Free(ref _lowLevelStruct.Info);
                _lowLevelStruct.InfoLen = new CULong(0);

                _disposed = true;
            }
        }

        /// <summary>
        /// Class destructor that disposes object if caller forgot to do so
        /// </summary>
        ~CkHkdfParams()
        {
            Dispose(false);
        }

        #endregion
    }
}
