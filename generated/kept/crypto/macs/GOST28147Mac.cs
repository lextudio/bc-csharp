using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Macs
{
    partial class Gost28147Mac
    {
        private const int BlockSize = 8;
        private const int MacSize = 4;

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            int gapLen = BlockSize - bufOff;

            if (input.Length > gapLen)
            {
                input[..gapLen].CopyTo(buf.AsSpan(bufOff));

                byte[] sum = new byte[buf.Length];
                if (firstStep)
                {
                    firstStep = false;
                    if (macIV != null)
                    {
                        Cm5Func(buf, macIV, sum);
                    }
                    else
                    {
                        Array.Copy(buf, 0, sum, 0, mac.Length);
                    }
                }
                else
                {
                    Cm5Func(buf, mac, sum);
                }

                Gost28147MacFunc(workingKey, sum, 0, mac, 0);

                bufOff = 0;
                input = input[gapLen..];

                while (input.Length > BlockSize)
                {
                    Cm5Func(input, mac, sum);
                    Gost28147MacFunc(workingKey, sum, 0, mac, 0);

                    input = input[BlockSize..];
                }
            }

            input.CopyTo(buf.AsSpan(bufOff));

            bufOff += input.Length;
        }

        /// <inheritdoc/>
        public int DoFinal(Span<byte> output)
        {
            //padding with zero
            while (bufOff < BlockSize)
            {
                buf[bufOff++] = 0;
            }

            byte[] sum = new byte[buf.Length];
            if (firstStep)
            {
                firstStep = false;
                Array.Copy(buf, 0, sum, 0, mac.Length);
            }
            else
            {
                Cm5Func(buf, 0, mac, sum);
            }

            Gost28147MacFunc(workingKey, sum, 0, mac, 0);

            mac.AsSpan((mac.Length / 2) - MacSize, MacSize).CopyTo(output);

            Reset();

            return MacSize;
        }

        private static void Cm5Func(byte[] buf, int bufOff, byte[] mac, byte[] sum)
        {
            for (int i = 0; i < BlockSize; ++i)
            {
                sum[i] = (byte)(buf[bufOff + i] ^ mac[i]);
            }
        }

        private static void Cm5Func(ReadOnlySpan<byte> buffer, ReadOnlySpan<byte> mac, Span<byte> sum)
        {
            for (int i = 0; i < BlockSize; ++i)
            {
                sum[i] = (byte)(buffer[i] ^ mac[i]);
            }
        }
    }
}
