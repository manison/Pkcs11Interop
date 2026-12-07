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
using System.Reflection;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;
using Net.Pkcs11Interop.HighLevelAPI.MechanismParams;
using HLA0 = Net.Pkcs11Interop.HighLevelAPI0;
using HLA1 = Net.Pkcs11Interop.HighLevelAPI1;
using LLA0 = Net.Pkcs11Interop.LowLevelAPI0;
using LLA1 = Net.Pkcs11Interop.LowLevelAPI1;

// Note: Code in this file is maintained manually.

namespace Net.Pkcs11Interop.Tests.HighLevelAPI
{
    /// <summary>
    /// Mechanism tests.
    /// </summary>
    [TestClass]
    public class _14_MechanismTest
    {
        /// <summary>
        /// Mechanism dispose test.
        /// </summary>
        [TestMethod]
        public void _01_DisposeMechanismTest()
        {
            byte[] parameter = new byte[8];
            System.Random rng = new Random();
            rng.NextBytes(parameter);

            // Unmanaged memory for mechanism parameter stored in low level CK_MECHANISM struct
            // is allocated by constructor class implementing IMechanism interface.
            IMechanism mechanism1 = Settings.Factories.MechanismFactory.Create(CKM.CKM_DES_CBC, parameter);

            // Do something interesting with mechanism

            // This unmanaged memory is freed by Dispose() method.
            mechanism1.Dispose();


            // Mechanism class can be used in using statement which defines a scope 
            // at the end of which an object will be disposed (and unmanaged memory freed).
            using (IMechanism mechanism2 = Settings.Factories.MechanismFactory.Create(CKM.CKM_DES_CBC, parameter))
            {
                // Do something interesting with mechanism
            }


            #pragma warning disable 0219

            // Explicit calling of Dispose() method can also be ommitted
            // and this is the prefered way how to use Mechanism class.
            IMechanism mechanism3 = Settings.Factories.MechanismFactory.Create(CKM.CKM_DES_CBC, parameter);

            // Do something interesting with mechanism

            // Dispose() method will be called (and unmanaged memory freed) by GC eventually
            // but we cannot be sure when will this occur.

            #pragma warning restore 0219
        }

        /// <summary>
        /// Mechanism with empty parameter test.
        /// </summary>
        [TestMethod]
        public void _02_EmptyParameterTest()
        {
            // Create mechanism without the parameter
            IMechanism mechanism = Settings.Factories.MechanismFactory.Create(CKM.CKM_RSA_PKCS);
            Assert.IsTrue(mechanism.Type == ConvertUtils.UInt64FromCKM(CKM.CKM_RSA_PKCS));

            // We access private Mechanism member just for the testing purposes
            if (Platform.StructPackingSize == 0)
            {
                HLA0.Mechanism mechanism0 = (HLA0.Mechanism)mechanism;
                LLA0.CK_MECHANISM ckMechanism0 = (LLA0.CK_MECHANISM)typeof(HLA0.Mechanism).GetField("_ckMechanism", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(mechanism0);
                Assert.IsTrue(ckMechanism0.Mechanism.Value == ConvertUtils.CULongFromCKM(CKM.CKM_RSA_PKCS).Value);
                Assert.IsTrue(ckMechanism0.Parameter == IntPtr.Zero);
                Assert.IsTrue(ckMechanism0.ParameterLen.Value == 0);
            }
            else
            {
                HLA1.Mechanism mechanism1 = (HLA1.Mechanism)mechanism;
                LLA1.CK_MECHANISM ckMechanism1 = (LLA1.CK_MECHANISM)typeof(HLA1.Mechanism).GetField("_ckMechanism", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(mechanism1);
                Assert.IsTrue(ckMechanism1.Mechanism.Value == ConvertUtils.CULongFromCKM(CKM.CKM_RSA_PKCS).Value);
                Assert.IsTrue(ckMechanism1.Parameter == IntPtr.Zero);
                Assert.IsTrue(ckMechanism1.ParameterLen.Value == 0);
            }
        }

        /// <summary>
        /// Mechanism with byte array parameter test.
        /// </summary>
        [TestMethod]
        public void _03_ByteArrayParameterTest()
        {
            byte[] parameter = new byte[16];
            System.Random rng = new Random();
            rng.NextBytes(parameter);

            // Create mechanism with the byte array parameter
            IMechanism mechanism = Settings.Factories.MechanismFactory.Create(CKM.CKM_AES_CBC, parameter);
            Assert.IsTrue(mechanism.Type == ConvertUtils.UInt64FromCKM(CKM.CKM_AES_CBC));

            // We access private members here just for the testing purposes
            if (Platform.StructPackingSize == 0)
            {
                HLA0.Mechanism mechanism0 = (HLA0.Mechanism)mechanism;
                LLA0.CK_MECHANISM ckMechanism0 = (LLA0.CK_MECHANISM)typeof(HLA0.Mechanism).GetField("_ckMechanism", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(mechanism0);
                Assert.IsTrue(ckMechanism0.Mechanism.Value == ConvertUtils.CULongFromCKM(CKM.CKM_AES_CBC).Value);
                Assert.IsTrue(ckMechanism0.Parameter != IntPtr.Zero);
                Assert.IsTrue(Convert.ToInt32(ckMechanism0.ParameterLen.Value) == parameter.Length);
            }
            else
            {
                HLA1.Mechanism mechanism1 = (HLA1.Mechanism)mechanism;
                LLA1.CK_MECHANISM ckMechanism1 = (LLA1.CK_MECHANISM)typeof(HLA1.Mechanism).GetField("_ckMechanism", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(mechanism1);
                Assert.IsTrue(ckMechanism1.Mechanism.Value == ConvertUtils.CULongFromCKM(CKM.CKM_AES_CBC).Value);
                Assert.IsTrue(ckMechanism1.Parameter != IntPtr.Zero);
                Assert.IsTrue(Convert.ToInt32(ckMechanism1.ParameterLen.Value) == parameter.Length);
            }

            parameter = null;

            // Create mechanism with null byte array parameter
            mechanism = Settings.Factories.MechanismFactory.Create(CKM.CKM_AES_CBC, parameter);
            Assert.IsTrue(mechanism.Type == ConvertUtils.UInt64FromCKM(CKM.CKM_AES_CBC));

            // We access private members here just for the testing purposes
            if (Platform.StructPackingSize == 0)
            {
                HLA0.Mechanism mechanism0 = (HLA0.Mechanism)mechanism;
                LLA0.CK_MECHANISM ckMechanism0 = (LLA0.CK_MECHANISM)typeof(HLA0.Mechanism).GetField("_ckMechanism", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(mechanism0);
                Assert.IsTrue(ckMechanism0.Mechanism.Value == ConvertUtils.CULongFromCKM(CKM.CKM_AES_CBC).Value);
                Assert.IsTrue(ckMechanism0.Parameter == IntPtr.Zero);
                Assert.IsTrue(ckMechanism0.ParameterLen.Value == 0);
            }
            else
            {
                HLA1.Mechanism mechanism1 = (HLA1.Mechanism)mechanism;
                LLA1.CK_MECHANISM ckMechanism1 = (LLA1.CK_MECHANISM)typeof(HLA1.Mechanism).GetField("_ckMechanism", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(mechanism1);
                Assert.IsTrue(ckMechanism1.Mechanism.Value == ConvertUtils.CULongFromCKM(CKM.CKM_AES_CBC).Value);
                Assert.IsTrue(ckMechanism1.Parameter == IntPtr.Zero);
                Assert.IsTrue(ckMechanism1.ParameterLen.Value == 0);
            }
        }

        /// <summary>
        /// Mechanism with object as parameter test.
        /// </summary>
        [TestMethod]
        public void _04_ObjectParameterTest()
        {
            byte[] data = new byte[24];
            System.Random rng = new Random();
            rng.NextBytes(data);

            // Specify mechanism parameters
            ICkKeyDerivationStringData parameter = Settings.Factories.MechanismParamsFactory.CreateCkKeyDerivationStringData(data);

            // Create mechanism with the object as parameter
            IMechanism mechanism = Settings.Factories.MechanismFactory.Create(CKM.CKM_XOR_BASE_AND_DATA, parameter);
            Assert.IsTrue(mechanism.Type == ConvertUtils.UInt64FromCKM(CKM.CKM_XOR_BASE_AND_DATA));

            // We access private Mechanism member here just for the testing purposes
            if (Platform.StructPackingSize == 0)
            {
                HLA0.Mechanism mechanism0 = (HLA0.Mechanism)mechanism;
                LLA0.CK_MECHANISM ckMechanism0 = (LLA0.CK_MECHANISM)typeof(HLA0.Mechanism).GetField("_ckMechanism", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(mechanism0);
                Assert.IsTrue(ckMechanism0.Mechanism.Value == ConvertUtils.CULongFromCKM(CKM.CKM_XOR_BASE_AND_DATA).Value);
                Assert.IsTrue(ckMechanism0.Parameter != IntPtr.Zero);
                Assert.IsTrue(Convert.ToInt32(ckMechanism0.ParameterLen.Value) == UnmanagedMemory.SizeOf(typeof(LLA0.MechanismParams.CK_KEY_DERIVATION_STRING_DATA)));
            }
            else
            {
                HLA1.Mechanism mechanism1 = (HLA1.Mechanism)mechanism;
                LLA1.CK_MECHANISM ckMechanism1 = (LLA1.CK_MECHANISM)typeof(HLA1.Mechanism).GetField("_ckMechanism", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(mechanism1);
                Assert.IsTrue(ckMechanism1.Mechanism.Value == ConvertUtils.CULongFromCKM(CKM.CKM_XOR_BASE_AND_DATA).Value);
                Assert.IsTrue(ckMechanism1.Parameter != IntPtr.Zero);
                Assert.IsTrue(Convert.ToInt32(ckMechanism1.ParameterLen.Value) == UnmanagedMemory.SizeOf(typeof(LLA1.MechanismParams.CK_KEY_DERIVATION_STRING_DATA)));
            }
        }
    }
}
