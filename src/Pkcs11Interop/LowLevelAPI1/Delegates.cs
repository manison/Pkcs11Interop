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
using Net.Pkcs11Interop.Common;

// Note: Code in this file is maintained manually.

namespace Net.Pkcs11Interop.LowLevelAPI1
{
    #region Delegate definitions

    // CULong C_Encrypt(CULong session, byte[] data, CULong dataLen, byte[] encryptedData, ref CULong encryptedDataLen);
    using unsafe C_EncryptPointer = delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, ref CULong, CULong>;

    // CULong C_EncryptUpdate(CULong session, byte[] part, CULong partLen, byte[] encryptedPart, ref CULong encryptedPartLen);
    using unsafe C_EncryptUpdatePointer = delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, ref CULong, CULong>;

    // CULong C_EncryptFinal(CULong session, byte[] lastEncryptedPart, ref CULong lastEncryptedPartLen)
    using unsafe C_EncryptFinalPointer = delegate* unmanaged[Cdecl]<CULong, byte*, ref CULong, CULong>;

    // CULong C_Decrypt(CULong session, byte[] encryptedData, CULong encryptedDataLen, byte[] data, ref CULong dataLen)
    using unsafe C_DecryptPointer = delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, ref CULong, CULong>;

    // CULong C_DecryptUpdate(CULong session, byte[] encryptedPart, CULong encryptedPartLen, byte[] part, ref CULong partLen)
    using unsafe C_DecryptUpdatePointer = delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, ref CULong, CULong>;

    // CULong C_DecryptFinal(CULong session, byte[] lastPart, ref CULong lastPartLen)
    using unsafe C_DecryptFinalPointer = delegate* unmanaged[Cdecl]<CULong, byte*, ref CULong, CULong>;

    // CULong C_EncapsulateKey(CULong session, ref CK_MECHANISM mechanism, CULong publicKey, CK_ATTRIBUTE[] template, CULong count, byte[] cipherText, ref CULong cipherTextLen, ref CULong key)
    using unsafe C_EncapsulateKeyPointer = delegate* unmanaged[Cdecl]<CULong, ref CK_MECHANISM, CULong, CK_ATTRIBUTE[], CULong, byte*, ref CULong, ref CULong, CULong>;

    // CULong C_DecapsulateKey(CULong session, ref CK_MECHANISM mechanism, CULong privateKey, CK_ATTRIBUTE[] template, CULong count, byte[] cipherText, CULong cipherTextLen, ref CULong key)
    using unsafe C_DecapsulateKeyPointer = delegate* unmanaged[Cdecl]<CULong, ref CK_MECHANISM, CULong, CK_ATTRIBUTE[], CULong, byte*, CULong, ref CULong, CULong>;


    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_InitializeDelegate(CK_C_INITIALIZE_ARGS initArgs);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_FinalizeDelegate(IntPtr reserved);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_GetInfoDelegate(ref CK_INFO info);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_GetFunctionListDelegate(out IntPtr functionList);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_GetSlotListDelegate([MarshalAs(UnmanagedType.U1)] bool tokenPresent, [Out] CULong[] slotList, ref CULong count);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_GetSlotInfoDelegate(CULong slotId, ref CK_SLOT_INFO info);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_GetTokenInfoDelegate(CULong slotId, ref CK_TOKEN_INFO info);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_GetMechanismListDelegate(CULong slotId, [Out] CULong[] mechanismList, ref CULong count);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_GetMechanismInfoDelegate(CULong slotId, CULong type, ref CK_MECHANISM_INFO info);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_InitTokenDelegate(CULong slotId, byte[] pin, CULong pinLen, byte[] label);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_InitPINDelegate(CULong session, byte[] pin, CULong pinLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_SetPINDelegate(CULong session, byte[] oldPin, CULong oldPinLen, byte[] newPin, CULong newPinLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_OpenSessionDelegate(CULong slotId, CULong flags, IntPtr application, IntPtr notify, ref CULong session);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_CloseSessionDelegate(CULong session);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_CloseAllSessionsDelegate(CULong slotId);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_GetSessionInfoDelegate(CULong session, ref CK_SESSION_INFO info);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_GetOperationStateDelegate(CULong session, byte[] operationState, ref CULong operationStateLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_SetOperationStateDelegate(CULong session, byte[] operationState, CULong operationStateLen, CULong encryptionKey, CULong authenticationKey);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_LoginDelegate(CULong session, CULong userType, byte[] pin, CULong pinLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_LogoutDelegate(CULong session);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_CreateObjectDelegate(CULong session, CK_ATTRIBUTE[] template, CULong count, ref CULong objectId);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_CopyObjectDelegate(CULong session, CULong objectId, CK_ATTRIBUTE[] template, CULong count, ref CULong newObjectId);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_DestroyObjectDelegate(CULong session, CULong objectId);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_GetObjectSizeDelegate(CULong session, CULong objectId, ref CULong size);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_GetAttributeValueDelegate(CULong session, CULong objectId, [In, Out] CK_ATTRIBUTE[] template, CULong count);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_SetAttributeValueDelegate(CULong session, CULong objectId, CK_ATTRIBUTE[] template, CULong count);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_FindObjectsInitDelegate(CULong session, CK_ATTRIBUTE[] template, CULong count);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_FindObjectsDelegate(CULong session, [Out] CULong[] objectId, CULong maxObjectCount, ref CULong objectCount);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_FindObjectsFinalDelegate(CULong session);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_EncryptInitDelegate(CULong session, ref CK_MECHANISM mechanism, CULong key);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_DecryptInitDelegate(CULong session, ref CK_MECHANISM mechanism, CULong key);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_DigestInitDelegate(CULong session, ref CK_MECHANISM mechanism);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_DigestDelegate(CULong session, byte[] data, CULong dataLen, byte[] digest, ref CULong digestLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_DigestUpdateDelegate(CULong session, byte[] part, CULong partLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_DigestKeyDelegate(CULong session, CULong key);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_DigestFinalDelegate(CULong session, byte[] digest, ref CULong digestLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_SignInitDelegate(CULong session, ref CK_MECHANISM mechanism, CULong key);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_SignDelegate(CULong session, byte[] data, CULong dataLen, byte[] signature, ref CULong signatureLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_SignUpdateDelegate(CULong session, byte[] part, CULong partLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_SignFinalDelegate(CULong session, byte[] signature, ref CULong signatureLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_SignRecoverInitDelegate(CULong session, ref CK_MECHANISM mechanism, CULong key);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_SignRecoverDelegate(CULong session, byte[] data, CULong dataLen, byte[] signature, ref CULong signatureLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_VerifyInitDelegate(CULong session, ref CK_MECHANISM mechanism, CULong key);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_VerifyDelegate(CULong session, byte[] data, CULong dataLen, byte[] signature, CULong signatureLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_VerifyUpdateDelegate(CULong session, byte[] part, CULong partLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_VerifyFinalDelegate(CULong session, byte[] signature, CULong signatureLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_VerifyRecoverInitDelegate(CULong session, ref CK_MECHANISM mechanism, CULong key);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_VerifyRecoverDelegate(CULong session, byte[] signature, CULong signatureLen, byte[] data, ref CULong dataLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_DigestEncryptUpdateDelegate(CULong session, byte[] part, CULong partLen, byte[] encryptedPart, ref CULong encryptedPartLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_DecryptDigestUpdateDelegate(CULong session, byte[] encryptedPart, CULong encryptedPartLen, byte[] part, ref CULong partLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_SignEncryptUpdateDelegate(CULong session, byte[] part, CULong partLen, byte[] encryptedPart, ref CULong encryptedPartLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_DecryptVerifyUpdateDelegate(CULong session, byte[] encryptedPart, CULong encryptedPartLen, byte[] part, ref CULong partLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_GenerateKeyDelegate(CULong session, ref CK_MECHANISM mechanism, CK_ATTRIBUTE[] template, CULong count, ref CULong key);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_GenerateKeyPairDelegate(CULong session, ref CK_MECHANISM mechanism, CK_ATTRIBUTE[] publicKeyTemplate, CULong publicKeyAttributeCount, CK_ATTRIBUTE[] privateKeyTemplate, CULong privateKeyAttributeCount, ref CULong publicKey, ref CULong privateKey);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_WrapKeyDelegate(CULong session, ref CK_MECHANISM mechanism, CULong wrappingKey, CULong key, byte[] wrappedKey, ref CULong wrappedKeyLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_UnwrapKeyDelegate(CULong session, ref CK_MECHANISM mechanism, CULong unwrappingKey, byte[] wrappedKey, CULong wrappedKeyLen, CK_ATTRIBUTE[] template, CULong attributeCount, ref CULong key);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_DeriveKeyDelegate(CULong session, ref CK_MECHANISM mechanism, CULong baseKey, CK_ATTRIBUTE[] template, CULong attributeCount, ref CULong key);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_SeedRandomDelegate(CULong session, byte[] seed, CULong seedLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_GenerateRandomDelegate(CULong session, byte[] randomData, CULong randomLen);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_GetFunctionStatusDelegate(CULong session);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_CancelFunctionDelegate(CULong session);
    
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate CULong C_WaitForSlotEventDelegate(CULong flags, ref CULong slot, IntPtr reserved);

    #endregion

    /// <summary>
    /// Holds delegates for all PKCS#11 functions
    /// </summary>
    internal class Delegates
    {
        #region Delegate instances

        /// <summary>
        /// Delegate for C_Initialize
        /// </summary>
        internal C_InitializeDelegate C_Initialize = null;

        /// <summary>
        /// Delegate for C_Finalize
        /// </summary>
        internal C_FinalizeDelegate C_Finalize = null;

        /// <summary>
        /// Delegate for C_GetInfo
        /// </summary>
        internal C_GetInfoDelegate C_GetInfo = null;

        /// <summary>
        /// Delegate for C_GetFunctionList
        /// </summary>
        internal C_GetFunctionListDelegate C_GetFunctionList = null;

        /// <summary>
        /// Delegate for C_GetSlotList
        /// </summary>
        internal C_GetSlotListDelegate C_GetSlotList = null;

        /// <summary>
        /// Delegate for C_GetSlotInfo
        /// </summary>
        internal C_GetSlotInfoDelegate C_GetSlotInfo = null;

        /// <summary>
        /// Delegate for C_GetTokenInfo
        /// </summary>
        internal C_GetTokenInfoDelegate C_GetTokenInfo = null;

        /// <summary>
        /// Delegate for C_GetMechanismList
        /// </summary>
        internal C_GetMechanismListDelegate C_GetMechanismList = null;

        /// <summary>
        /// Delegate for C_GetMechanismInfo
        /// </summary>
        internal C_GetMechanismInfoDelegate C_GetMechanismInfo = null;

        /// <summary>
        /// Delegate for C_InitToken
        /// </summary>
        internal C_InitTokenDelegate C_InitToken = null;

        /// <summary>
        /// Delegate for C_InitPIN
        /// </summary>
        internal C_InitPINDelegate C_InitPIN = null;

        /// <summary>
        /// Delegate for C_SetPIN
        /// </summary>
        internal C_SetPINDelegate C_SetPIN = null;

        /// <summary>
        /// Delegate for C_OpenSession
        /// </summary>
        internal C_OpenSessionDelegate C_OpenSession = null;

        /// <summary>
        /// Delegate for C_CloseSession
        /// </summary>
        internal C_CloseSessionDelegate C_CloseSession = null;

        /// <summary>
        /// Delegate for C_CloseAllSessions
        /// </summary>
        internal C_CloseAllSessionsDelegate C_CloseAllSessions = null;

        /// <summary>
        /// Delegate for C_GetSessionInfo
        /// </summary>
        internal C_GetSessionInfoDelegate C_GetSessionInfo = null;

        /// <summary>
        /// Delegate for C_GetOperationState
        /// </summary>
        internal C_GetOperationStateDelegate C_GetOperationState = null;

        /// <summary>
        /// Delegate for C_SetOperationState
        /// </summary>
        internal C_SetOperationStateDelegate C_SetOperationState = null;

        /// <summary>
        /// Delegate for C_Login
        /// </summary>
        internal C_LoginDelegate C_Login = null;

        /// <summary>
        /// Delegate for C_Logout
        /// </summary>
        internal C_LogoutDelegate C_Logout = null;

        /// <summary>
        /// Delegate for C_CreateObject
        /// </summary>
        internal C_CreateObjectDelegate C_CreateObject = null;

        /// <summary>
        /// Delegate for C_CopyObject
        /// </summary>
        internal C_CopyObjectDelegate C_CopyObject = null;

        /// <summary>
        /// Delegate for C_DestroyObject
        /// </summary>
        internal C_DestroyObjectDelegate C_DestroyObject = null;

        /// <summary>
        /// Delegate for C_GetObjectSize
        /// </summary>
        internal C_GetObjectSizeDelegate C_GetObjectSize = null;

        /// <summary>
        /// Delegate for C_GetAttributeValue
        /// </summary>
        internal C_GetAttributeValueDelegate C_GetAttributeValue = null;

        /// <summary>
        /// Delegate for C_SetAttributeValue
        /// </summary>
        internal C_SetAttributeValueDelegate C_SetAttributeValue = null;

        /// <summary>
        /// Delegate for C_FindObjectsInit
        /// </summary>
        internal C_FindObjectsInitDelegate C_FindObjectsInit = null;

        /// <summary>
        /// Delegate for C_FindObjects
        /// </summary>
        internal C_FindObjectsDelegate C_FindObjects = null;

        /// <summary>
        /// Delegate for C_FindObjectsFinal
        /// </summary>
        internal C_FindObjectsFinalDelegate C_FindObjectsFinal = null;

        /// <summary>
        /// Delegate for C_EncryptInit
        /// </summary>
        internal C_EncryptInitDelegate C_EncryptInit = null;

        /// <summary>
        /// Pointer for C_Encrypt
        /// </summary>
        unsafe internal C_EncryptPointer C_Encrypt = null;

        /// <summary>
        /// Pointer for C_EncryptUpdate
        /// </summary>
        unsafe internal C_EncryptUpdatePointer C_EncryptUpdate = null;

        /// <summary>
        /// Pointer for C_EncryptFinal
        /// </summary>
        unsafe internal C_EncryptFinalPointer C_EncryptFinal = null;

        /// <summary>
        /// Delegate for C_DecryptInit
        /// </summary>
        internal C_DecryptInitDelegate C_DecryptInit = null;

        /// <summary>
        /// Pointer for C_Decrypt
        /// </summary>
        unsafe internal C_DecryptPointer C_Decrypt = null;

        /// <summary>
        /// Pointer for C_DecryptUpdate
        /// </summary>
        unsafe internal C_DecryptUpdatePointer C_DecryptUpdate = null;

        /// <summary>
        /// Pointer for C_DecryptFinal
        /// </summary>
        unsafe internal C_DecryptFinalPointer C_DecryptFinal = null;

        /// <summary>
        /// Delegate for C_DigestInit
        /// </summary>
        internal C_DigestInitDelegate C_DigestInit = null;

        /// <summary>
        /// Delegate for C_Digest
        /// </summary>
        internal C_DigestDelegate C_Digest = null;

        /// <summary>
        /// Delegate for C_DigestUpdate
        /// </summary>
        internal C_DigestUpdateDelegate C_DigestUpdate = null;

        /// <summary>
        /// Delegate for C_DigestKey
        /// </summary>
        internal C_DigestKeyDelegate C_DigestKey = null;

        /// <summary>
        /// Delegate for C_DigestFinal
        /// </summary>
        internal C_DigestFinalDelegate C_DigestFinal = null;

        /// <summary>
        /// Delegate for C_SignInit
        /// </summary>
        internal C_SignInitDelegate C_SignInit = null;

        /// <summary>
        /// Delegate for C_Sign
        /// </summary>
        internal C_SignDelegate C_Sign = null;

        /// <summary>
        /// Delegate for C_SignUpdate
        /// </summary>
        internal C_SignUpdateDelegate C_SignUpdate = null;

        /// <summary>
        /// Delegate for C_SignFinal
        /// </summary>
        internal C_SignFinalDelegate C_SignFinal = null;

        /// <summary>
        /// Delegate for C_SignRecoverInit
        /// </summary>
        internal C_SignRecoverInitDelegate C_SignRecoverInit = null;

        /// <summary>
        /// Delegate for C_SignRecover
        /// </summary>
        internal C_SignRecoverDelegate C_SignRecover = null;

        /// <summary>
        /// Delegate for C_VerifyInit
        /// </summary>
        internal C_VerifyInitDelegate C_VerifyInit = null;

        /// <summary>
        /// Delegate for C_Verify
        /// </summary>
        internal C_VerifyDelegate C_Verify = null;

        /// <summary>
        /// Delegate for C_VerifyUpdate
        /// </summary>
        internal C_VerifyUpdateDelegate C_VerifyUpdate = null;

        /// <summary>
        /// Delegate for C_VerifyFinal
        /// </summary>
        internal C_VerifyFinalDelegate C_VerifyFinal = null;

        /// <summary>
        /// Delegate for C_VerifyRecoverInit
        /// </summary>
        internal C_VerifyRecoverInitDelegate C_VerifyRecoverInit = null;

        /// <summary>
        /// Delegate for C_VerifyRecover
        /// </summary>
        internal C_VerifyRecoverDelegate C_VerifyRecover = null;

        /// <summary>
        /// Delegate for C_DigestEncryptUpdate
        /// </summary>
        internal C_DigestEncryptUpdateDelegate C_DigestEncryptUpdate = null;

        /// <summary>
        /// Delegate for C_DecryptDigestUpdate
        /// </summary>
        internal C_DecryptDigestUpdateDelegate C_DecryptDigestUpdate = null;

        /// <summary>
        /// Delegate for C_SignEncryptUpdate
        /// </summary>
        internal C_SignEncryptUpdateDelegate C_SignEncryptUpdate = null;

        /// <summary>
        /// Delegate for C_DecryptVerifyUpdate
        /// </summary>
        internal C_DecryptVerifyUpdateDelegate C_DecryptVerifyUpdate = null;

        /// <summary>
        /// Delegate for C_GenerateKey
        /// </summary>
        internal C_GenerateKeyDelegate C_GenerateKey = null;

        /// <summary>
        /// Delegate for C_GenerateKeyPair
        /// </summary>
        internal C_GenerateKeyPairDelegate C_GenerateKeyPair = null;

        /// <summary>
        /// Delegate for C_WrapKey
        /// </summary>
        internal C_WrapKeyDelegate C_WrapKey = null;

        /// <summary>
        /// Delegate for C_UnwrapKey
        /// </summary>
        internal C_UnwrapKeyDelegate C_UnwrapKey = null;

        /// <summary>
        /// Delegate for C_DeriveKey
        /// </summary>
        internal C_DeriveKeyDelegate C_DeriveKey = null;

        /// <summary>
        /// Delegate for C_SeedRandom
        /// </summary>
        internal C_SeedRandomDelegate C_SeedRandom = null;

        /// <summary>
        /// Delegate for C_GenerateRandom
        /// </summary>
        internal C_GenerateRandomDelegate C_GenerateRandom = null;

        /// <summary>
        /// Delegate for C_GetFunctionStatus
        /// </summary>
        internal C_GetFunctionStatusDelegate C_GetFunctionStatus = null;

        /// <summary>
        /// Delegate for C_CancelFunction
        /// </summary>
        internal C_CancelFunctionDelegate C_CancelFunction = null;

        /// <summary>
        /// Delegate for C_WaitForSlotEvent
        /// </summary>
        internal C_WaitForSlotEventDelegate C_WaitForSlotEvent = null;

        /// <summary>
        /// Pointer for C_EncapsulateKey
        /// </summary>
        unsafe internal C_EncapsulateKeyPointer C_EncapsulateKey;

        /// <summary>
        /// Pointer for C_EncapsulateKey
        /// </summary>
        unsafe internal C_DecapsulateKeyPointer C_DecapsulateKey;

        #endregion

        /// <summary>
        /// Initializes new instance of Delegates class
        /// </summary>
        /// <param name="libraryHandle">Handle to the PKCS#11 library</param>
        internal Delegates(IntPtr libraryHandle)
        {
            ArgumentOutOfRangeException.ThrowIfZero(libraryHandle);
            InitializeModern(libraryHandle);
        }

        private void InitializeModern(nint libraryHandle)
        {
            if (UnmanagedLibrary.TryGetFunctionPointer(libraryHandle, "C_GetInterfaceList", out nint cGetInterfaceListPtr))
            {
                InitializeWithGetInterface(libraryHandle, cGetInterfaceListPtr);
            }
            else
            {
                InitializeWithGetFunctionList(libraryHandle);
            }
        }

        private unsafe void InitializeWithGetInterface(nint libraryHandle, nint cGetInterfaceListPtr)
        {
            var cGetInterfaceListFn = (delegate* unmanaged[Cdecl]<CK_INTERFACE*, ref CULong, CULong>)cGetInterfaceListPtr;
            CULong count = new CULong(0);
            CKR rv = ConvertUtils.CULongToCKR(cGetInterfaceListFn(null, ref count));
            if ((rv != CKR.CKR_OK) || (count.Value == 0))
                throw new Pkcs11Exception("C_GetInterfaceList", rv);
            Span<CK_INTERFACE> interfaces = stackalloc CK_INTERFACE[(int)count.Value];
            fixed (CK_INTERFACE* interfacesPtr = interfaces)
                rv = ConvertUtils.CULongToCKR(cGetInterfaceListFn(interfacesPtr, ref count));
            if (rv != CKR.CKR_OK)
                throw new Pkcs11Exception("C_GetInterfaceList", rv);
            InitializeWithInterface(libraryHandle, interfaces.Slice(0, (int)count.Value));
        }

        private unsafe void InitializeWithInterface(nint libraryHandle, ReadOnlySpan<CK_INTERFACE> interfaces)
        {
            int bestInterfaceIndex = -1;
            for (int i = 0; i < interfaces.Length; i++)
            {
                if (!IsPkcs11Interface(interfaces[i].InterfaceName))
                {
                    continue;
                }

                var versionPtr = (CK_VERSION*)interfaces[i].FunctionList;
                if (IsVersionSupported(versionPtr->Major, versionPtr->Minor))
                {
                    if (bestInterfaceIndex == -1)
                    {
                        bestInterfaceIndex = i;
                    }
                    else
                    {
                        var versionBestSoFarPtr = (CK_VERSION*)interfaces[bestInterfaceIndex].FunctionList;
                        var versionBestSoFar = PackVersion(versionBestSoFarPtr->Major, versionBestSoFarPtr->Minor);
                        var version = PackVersion(versionPtr->Major, versionPtr->Minor);
                        if (version > versionBestSoFar)
                        {
                            bestInterfaceIndex = i;
                        }
                    }
                }
            }

            if (bestInterfaceIndex == -1)
            {
                throw new NotSupportedException("PKCS#11 library has no supported interface.");
            }

            Initialize((CK_FUNCTION_LIST *)interfaces[bestInterfaceIndex].FunctionList);
        }

        private static unsafe bool IsPkcs11Interface(byte* name)
            => IsPkcs11Interface(MemoryMarshal.CreateReadOnlySpanFromNullTerminated(name));

        private static bool IsPkcs11Interface(ReadOnlySpan<byte> name)
        {
            ReadOnlySpan<byte> pkcs11InterfaceName = "PKCS 11"u8;
            return name.SequenceEqual(pkcs11InterfaceName);
        }

        private static bool IsVersionSupported(byte major, byte minor)
            => (major == 3 && (minor >= 0 && minor <= 2)) || (major == 2 && minor == 40);

        private static int PackVersion(byte major, byte minor) => (major << 8) | minor;

        /// <summary>
        /// Get delegates with C_GetFunctionList function from the dynamically loaded shared PKCS#11 library
        /// </summary>
        /// <param name="libraryHandle">Handle to the PKCS#11 library</param>
        private void InitializeWithGetFunctionList(IntPtr libraryHandle)
        {
            IntPtr cGetFunctionListPtr = UnmanagedLibrary.GetFunctionPointer(libraryHandle, "C_GetFunctionList");
            C_GetFunctionListDelegate cGetFunctionList = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GetFunctionListDelegate>(cGetFunctionListPtr);

            IntPtr functionList = IntPtr.Zero;

            CKR rv = ConvertUtils.CULongToCKR(cGetFunctionList(out functionList));
            if ((rv != CKR.CKR_OK) || (functionList == IntPtr.Zero))
                throw new Pkcs11Exception("C_GetFunctionList", rv);

            unsafe
            {
                Initialize((CK_FUNCTION_LIST*)functionList);
            }
        }

        /// <summary>
        /// Get delegates from unmanaged function pointers
        /// </summary>
        /// <param name="ckFunctionList">Structure which contains cryptoki function pointers</param>
        private unsafe void Initialize(CK_FUNCTION_LIST *ckFunctionList)
        {
            nint* functions = (nint*)&ckFunctionList->FirstFunction;
            int version = PackVersion(ckFunctionList->version.Major, ckFunctionList->version.Minor);
            C_Initialize = UnmanagedLibrary.GetDelegateForFunctionPointer<C_InitializeDelegate>(functions[(int)FunctionIndex.C_Initialize]);
            C_Finalize = UnmanagedLibrary.GetDelegateForFunctionPointer<C_FinalizeDelegate>(functions[(int)FunctionIndex.C_Finalize]);
            C_GetInfo = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GetInfoDelegate>(functions[(int)FunctionIndex.C_GetInfo]);
            C_GetFunctionList = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GetFunctionListDelegate>(functions[(int)FunctionIndex.C_GetFunctionList]);
            C_GetSlotList = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GetSlotListDelegate>(functions[(int)FunctionIndex.C_GetSlotList]);
            C_GetSlotInfo = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GetSlotInfoDelegate>(functions[(int)FunctionIndex.C_GetSlotInfo]);
            C_GetTokenInfo = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GetTokenInfoDelegate>(functions[(int)FunctionIndex.C_GetTokenInfo]);
            C_GetMechanismList = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GetMechanismListDelegate>(functions[(int)FunctionIndex.C_GetMechanismList]);
            C_GetMechanismInfo = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GetMechanismInfoDelegate>(functions[(int)FunctionIndex.C_GetMechanismInfo]);
            C_InitToken = UnmanagedLibrary.GetDelegateForFunctionPointer<C_InitTokenDelegate>(functions[(int)FunctionIndex.C_InitToken]);
            C_InitPIN = UnmanagedLibrary.GetDelegateForFunctionPointer<C_InitPINDelegate>(functions[(int)FunctionIndex.C_InitPIN]);
            C_SetPIN = UnmanagedLibrary.GetDelegateForFunctionPointer<C_SetPINDelegate>(functions[(int)FunctionIndex.C_SetPIN]);
            C_OpenSession = UnmanagedLibrary.GetDelegateForFunctionPointer<C_OpenSessionDelegate>(functions[(int)FunctionIndex.C_OpenSession]);
            C_CloseSession = UnmanagedLibrary.GetDelegateForFunctionPointer<C_CloseSessionDelegate>(functions[(int)FunctionIndex.C_CloseSession]);
            C_CloseAllSessions = UnmanagedLibrary.GetDelegateForFunctionPointer<C_CloseAllSessionsDelegate>(functions[(int)FunctionIndex.C_CloseAllSessions]);
            C_GetSessionInfo = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GetSessionInfoDelegate>(functions[(int)FunctionIndex.C_GetSessionInfo]);
            C_GetOperationState = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GetOperationStateDelegate>(functions[(int)FunctionIndex.C_GetOperationState]);
            C_SetOperationState = UnmanagedLibrary.GetDelegateForFunctionPointer<C_SetOperationStateDelegate>(functions[(int)FunctionIndex.C_SetOperationState]);
            C_Login = UnmanagedLibrary.GetDelegateForFunctionPointer<C_LoginDelegate>(functions[(int)FunctionIndex.C_Login]);
            C_Logout = UnmanagedLibrary.GetDelegateForFunctionPointer<C_LogoutDelegate>(functions[(int)FunctionIndex.C_Logout]);
            C_CreateObject = UnmanagedLibrary.GetDelegateForFunctionPointer<C_CreateObjectDelegate>(functions[(int)FunctionIndex.C_CreateObject]);
            C_CopyObject = UnmanagedLibrary.GetDelegateForFunctionPointer<C_CopyObjectDelegate>(functions[(int)FunctionIndex.C_CopyObject]);
            C_DestroyObject = UnmanagedLibrary.GetDelegateForFunctionPointer<C_DestroyObjectDelegate>(functions[(int)FunctionIndex.C_DestroyObject]);
            C_GetObjectSize = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GetObjectSizeDelegate>(functions[(int)FunctionIndex.C_GetObjectSize]);
            C_GetAttributeValue = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GetAttributeValueDelegate>(functions[(int)FunctionIndex.C_GetAttributeValue]);
            C_SetAttributeValue = UnmanagedLibrary.GetDelegateForFunctionPointer<C_SetAttributeValueDelegate>(functions[(int)FunctionIndex.C_SetAttributeValue]);
            C_FindObjectsInit = UnmanagedLibrary.GetDelegateForFunctionPointer<C_FindObjectsInitDelegate>(functions[(int)FunctionIndex.C_FindObjectsInit]);
            C_FindObjects = UnmanagedLibrary.GetDelegateForFunctionPointer<C_FindObjectsDelegate>(functions[(int)FunctionIndex.C_FindObjects]);
            C_FindObjectsFinal = UnmanagedLibrary.GetDelegateForFunctionPointer<C_FindObjectsFinalDelegate>(functions[(int)FunctionIndex.C_FindObjectsFinal]);
            C_EncryptInit = UnmanagedLibrary.GetDelegateForFunctionPointer<C_EncryptInitDelegate>(functions[(int)FunctionIndex.C_EncryptInit]);
            C_Encrypt = (C_EncryptPointer)functions[(int)FunctionIndex.C_Encrypt];
            C_EncryptUpdate = (C_EncryptUpdatePointer)functions[(int)FunctionIndex.C_EncryptUpdate];
            C_EncryptFinal = (C_EncryptFinalPointer)functions[(int)FunctionIndex.C_EncryptFinal];
            C_DecryptInit = UnmanagedLibrary.GetDelegateForFunctionPointer<C_DecryptInitDelegate>(functions[(int)FunctionIndex.C_DecryptInit]);
            C_Decrypt = (C_DecryptPointer)functions[(int)FunctionIndex.C_Decrypt];
            C_DecryptUpdate = (C_DecryptUpdatePointer)(functions[(int)FunctionIndex.C_DecryptUpdate]);
            C_DecryptFinal = (C_DecryptFinalPointer)(functions[(int)FunctionIndex.C_DecryptFinal]);
            C_DigestInit = UnmanagedLibrary.GetDelegateForFunctionPointer<C_DigestInitDelegate>(functions[(int)FunctionIndex.C_DigestInit]);
            C_Digest = UnmanagedLibrary.GetDelegateForFunctionPointer<C_DigestDelegate>(functions[(int)FunctionIndex.C_Digest]);
            C_DigestUpdate = UnmanagedLibrary.GetDelegateForFunctionPointer<C_DigestUpdateDelegate>(functions[(int)FunctionIndex.C_DigestUpdate]);
            C_DigestKey = UnmanagedLibrary.GetDelegateForFunctionPointer<C_DigestKeyDelegate>(functions[(int)FunctionIndex.C_DigestKey]);
            C_DigestFinal = UnmanagedLibrary.GetDelegateForFunctionPointer<C_DigestFinalDelegate>(functions[(int)FunctionIndex.C_DigestFinal]);
            C_SignInit = UnmanagedLibrary.GetDelegateForFunctionPointer<C_SignInitDelegate>(functions[(int)FunctionIndex.C_SignInit]);
            C_Sign = UnmanagedLibrary.GetDelegateForFunctionPointer<C_SignDelegate>(functions[(int)FunctionIndex.C_Sign]);
            C_SignUpdate = UnmanagedLibrary.GetDelegateForFunctionPointer<C_SignUpdateDelegate>(functions[(int)FunctionIndex.C_SignUpdate]);
            C_SignFinal = UnmanagedLibrary.GetDelegateForFunctionPointer<C_SignFinalDelegate>(functions[(int)FunctionIndex.C_SignFinal]);
            C_SignRecoverInit = UnmanagedLibrary.GetDelegateForFunctionPointer<C_SignRecoverInitDelegate>(functions[(int)FunctionIndex.C_SignRecoverInit]);
            C_SignRecover = UnmanagedLibrary.GetDelegateForFunctionPointer<C_SignRecoverDelegate>(functions[(int)FunctionIndex.C_SignRecover]);
            C_VerifyInit = UnmanagedLibrary.GetDelegateForFunctionPointer<C_VerifyInitDelegate>(functions[(int)FunctionIndex.C_VerifyInit]);
            C_Verify = UnmanagedLibrary.GetDelegateForFunctionPointer<C_VerifyDelegate>(functions[(int)FunctionIndex.C_Verify]);
            C_VerifyUpdate = UnmanagedLibrary.GetDelegateForFunctionPointer<C_VerifyUpdateDelegate>(functions[(int)FunctionIndex.C_VerifyUpdate]);
            C_VerifyFinal = UnmanagedLibrary.GetDelegateForFunctionPointer<C_VerifyFinalDelegate>(functions[(int)FunctionIndex.C_VerifyFinal]);
            C_VerifyRecoverInit = UnmanagedLibrary.GetDelegateForFunctionPointer<C_VerifyRecoverInitDelegate>(functions[(int)FunctionIndex.C_VerifyRecoverInit]);
            C_VerifyRecover = UnmanagedLibrary.GetDelegateForFunctionPointer<C_VerifyRecoverDelegate>(functions[(int)FunctionIndex.C_VerifyRecover]);
            C_DigestEncryptUpdate = UnmanagedLibrary.GetDelegateForFunctionPointer<C_DigestEncryptUpdateDelegate>(functions[(int)FunctionIndex.C_DigestEncryptUpdate]);
            C_DecryptDigestUpdate = UnmanagedLibrary.GetDelegateForFunctionPointer<C_DecryptDigestUpdateDelegate>(functions[(int)FunctionIndex.C_DecryptDigestUpdate]);
            C_SignEncryptUpdate = UnmanagedLibrary.GetDelegateForFunctionPointer<C_SignEncryptUpdateDelegate>(functions[(int)FunctionIndex.C_SignEncryptUpdate]);
            C_DecryptVerifyUpdate = UnmanagedLibrary.GetDelegateForFunctionPointer<C_DecryptVerifyUpdateDelegate>(functions[(int)FunctionIndex.C_DecryptVerifyUpdate]);
            C_GenerateKey = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GenerateKeyDelegate>(functions[(int)FunctionIndex.C_GenerateKey]);
            C_GenerateKeyPair = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GenerateKeyPairDelegate>(functions[(int)FunctionIndex.C_GenerateKeyPair]);
            C_WrapKey = UnmanagedLibrary.GetDelegateForFunctionPointer<C_WrapKeyDelegate>(functions[(int)FunctionIndex.C_WrapKey]);
            C_UnwrapKey = UnmanagedLibrary.GetDelegateForFunctionPointer<C_UnwrapKeyDelegate>(functions[(int)FunctionIndex.C_UnwrapKey]);
            C_DeriveKey = UnmanagedLibrary.GetDelegateForFunctionPointer<C_DeriveKeyDelegate>(functions[(int)FunctionIndex.C_DeriveKey]);
            C_SeedRandom = UnmanagedLibrary.GetDelegateForFunctionPointer<C_SeedRandomDelegate>(functions[(int)FunctionIndex.C_SeedRandom]);
            C_GenerateRandom = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GenerateRandomDelegate>(functions[(int)FunctionIndex.C_GenerateRandom]);
            C_GetFunctionStatus = UnmanagedLibrary.GetDelegateForFunctionPointer<C_GetFunctionStatusDelegate>(functions[(int)FunctionIndex.C_GetFunctionStatus]);
            C_CancelFunction = UnmanagedLibrary.GetDelegateForFunctionPointer<C_CancelFunctionDelegate>(functions[(int)FunctionIndex.C_CancelFunction]);
            C_WaitForSlotEvent = UnmanagedLibrary.GetDelegateForFunctionPointer<C_WaitForSlotEventDelegate>(functions[(int)FunctionIndex.C_WaitForSlotEvent]);
            if (version < 0x0302)
                return;
            C_EncapsulateKey = (C_EncapsulateKeyPointer)(functions[(int)FunctionIndex.C_EncapsulateKey]);
            C_DecapsulateKey = (C_DecapsulateKeyPointer)(functions[(int)FunctionIndex.C_DecapsulateKey]);
        }
    }
}
