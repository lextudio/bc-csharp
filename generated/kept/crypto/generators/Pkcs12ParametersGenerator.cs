using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Generators
{
    partial class Pkcs12ParametersGenerator
    {

        private byte[] GenerateDerivedKey(byte idByte, int n)
        {
            byte[] dKey = new byte[n];
            GenerateDerivedKey(idByte, dKey);
            return dKey;
        }

        /**
         * generation of a derived key ala Pkcs12 V1.0.
         */
        private void GenerateDerivedKey(byte idByte, Span<byte> dKey)
        {
            byte[] D = new byte[v];
            Arrays.Fill(D, idByte);

            byte[] S = Array.Empty<byte>();
            if (!Arrays.IsNullOrEmpty(mSalt))
            {
                S = new byte[v * ((mSalt.Length + v - 1) / v)];
                RepeatFill(mSalt, S);
            }

            byte[] P = Array.Empty<byte>();
            if (!Arrays.IsNullOrEmpty(mPassword))
            {
                P = new byte[v * ((mPassword.Length + v - 1) / v)];
                RepeatFill(mPassword, P);
            }

            byte[] I = Arrays.Concatenate(S, P);

            byte[] A = new byte[u];
            byte[] B = new byte[v];
            int c = (dKey.Length + u - 1) / u;

            for (int i = 1; i <= c; i++)
            {
                digest.BlockUpdate(D, 0, D.Length);
                digest.BlockUpdate(I, 0, I.Length);
                digest.DoFinal(A, 0);

                for (int j = 1; j < mIterationCount; j++)
                {
                    digest.BlockUpdate(A, 0, A.Length);
                    digest.DoFinal(A, 0);
                }

                RepeatFill(A, B);

                for (int j_v = 0; j_v < I.Length; j_v += v)
                {
                    Adjust(I, j_v, B);
                }

                if (i == c)
                {
                    dKey.Slice((i - 1) * u).CopyFrom(A);
                }
                else
                {
                    A.CopyTo(dKey.Slice((i - 1) * u));
                }
            }
        }

        /// <inheritdoc/>
        public override ICipherParameters GenerateDerivedParameters(string algorithm, int keySize)
        {
            keySize /= 8;

            byte[] dKey = GenerateDerivedKey(KeyMaterial, keySize);

            return ParameterUtilities.CreateKeyParameter(algorithm, dKey, 0, keySize);
        }

        /// <inheritdoc/>
        public override ICipherParameters GenerateDerivedParameters(string algorithm, int keySize, int ivSize)
        {
            keySize /= 8;
            ivSize /= 8;

            byte[] dKey = GenerateDerivedKey(KeyMaterial, keySize);
            KeyParameter key = ParameterUtilities.CreateKeyParameter(algorithm, dKey, 0, keySize);

            return ParametersWithIV.Create(key, ivSize, this,
                (bytes, self) => self.GenerateDerivedKey(IVMaterial, bytes));
        }

        private static void RepeatFill(byte[] x, byte[] z)
        {
            int len_x = x.Length, len_z = z.Length, pos = 0;
            while (pos < len_z - len_x)
            {
                Array.Copy(x, 0, z, pos, len_x);
                pos += len_x;
            }
            Array.Copy(x, 0, z, pos, len_z - pos);
        }
    }
}
