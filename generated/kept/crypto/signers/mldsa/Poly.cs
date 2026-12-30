using System;
using System.Diagnostics;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers.MLDsa
{
    partial class Poly
    {
        private const int N = MLDsaEngine.N;

        private static int RejectUniform(int[] coeffs, int off, int len, byte[] buf, int buflen)
        {
            int ctr = 0, pos = 0;
            while (ctr < len && pos + 3 <= buflen)
            {
                uint t = buf[pos++];
                t |= (uint)buf[pos++] << 8;
                t |= (uint)buf[pos++] << 16;
                t &= 0x7FFFFF;

                if (t < MLDsaEngine.Q)
                {
                    coeffs[off + ctr++] = (int)t;
                }
            }
            return ctr;
        }

        private static int RejectEta(int[] coeffs, int off, int len, byte[] buf, int buflen, int eta)
        {
            int ctr = 0, pos = 0;

            while (ctr < len && pos < buflen)
            {
                byte b = buf[pos++];
                uint t0 = (uint)b & 0x0F;
                uint t1 = (uint)b >> 4;
                if (eta == 2)
                {
                    if (t0 < 15)
                    {
                        t0 = t0 - (205 * t0 >> 10) * 5;
                        coeffs[off + ctr++] = (int)(2 - t0);
                    }
                    if (t1 < 15 && ctr < len)
                    {
                        t1 = t1 - (205 * t1 >> 10) * 5;
                        coeffs[off + ctr++] = (int)(2 - t1);
                    }
                }
                else if (eta == 4)
                {
                    if (t0 < 9)
                    {
                        coeffs[off + ctr++] = (int)(4 - t0);
                    }
                    if (t1 < 9 && ctr < len)
                    {
                        coeffs[off + ctr++] = (int)(4 - t1);
                    }
                }
            }
            return ctr;
        }

        public void Add(Poly a)
        {
            for (int i = 0; i < N; i++)
            {
                m_coeffs[i] += a.m_coeffs[i];
            }
        }

        public void InverseNttToMont() => Ntt.InverseNttToMont(m_coeffs);

        public void PolyT1Pack(byte[] buf, int bufOff)
        {
            for (int i = 0; i < N / 4; ++i)
            {
                int t0 = m_coeffs[4 * i + 0];
                int t1 = m_coeffs[4 * i + 1];
                int t2 = m_coeffs[4 * i + 2];
                int t3 = m_coeffs[4 * i + 3];

                Pack.UInt32_To_LE((uint)(t0 | t1 << 10 | t2 << 20 | t3 << 30), buf, bufOff + 5 * i);
                buf[bufOff + 5 * i + 4] = (byte)(t3 >> 2);
            }
        }

        public void PolyT1Unpack(byte[] a, int aOff)
        {
            for (int i = 0; i < N / 4; ++i)
            {
                uint t0 = Pack.LE_To_UInt32(a, aOff + 5 * i);
                uint t1 = a[aOff + 5 * i + 4];

                m_coeffs[4 * i + 0] = (int)t0 & 0x3FF;
                m_coeffs[4 * i + 1] = (int)(t0 >> 10) & 0x3FF;
                m_coeffs[4 * i + 2] = (int)(t0 >> 20) & 0x3FF;
                m_coeffs[4 * i + 3] = (int)(t0 >> 30 | t1 << 2) & 0x3FF;
            }
        }
    }
}
