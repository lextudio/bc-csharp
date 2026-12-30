using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using AdvSimd = System.Runtime.Intrinsics.Arm.AdvSimd;

using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes.Gcm;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Modes
{
    partial class GcmBlockCipher
: IAeadBlockCipher
    {
        private static readonly Vector128<byte> ReverseBytesMask =
            Vector128.Create((byte)15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);

        private static bool IsFourWaySupported => IsFourWaySupportedX86 || IsFourWaySupportedArm;

        private static bool IsFourWaySupportedX86 =>
            Org.BouncyCastle.Runtime.Intrinsics.X86.Pclmulqdq.IsEnabled &&
            Org.BouncyCastle.Runtime.Intrinsics.X86.Ssse3.IsEnabled &&
            Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked;

        private static bool IsFourWaySupportedArm =>
            Org.BouncyCastle.Runtime.Intrinsics.Arm.Aes.IsEnabled &&
            Org.BouncyCastle.Runtime.Intrinsics.Arm.AdvSimd.IsEnabled &&
            Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector128<byte> ReverseBytesArm(Vector128<byte> x)
        {
            var t = AdvSimd.ReverseElement8(x.AsUInt64()).AsByte();
            return AdvSimd.ExtractVector128(t, t, 8);
        }

        internal static IGcmMultiplier CreateGcmMultiplier()
        {
            if (BasicGcmMultiplier.IsHardwareAccelerated)
                return new BasicGcmMultiplier();

            return new Tables4kGcmMultiplier();
        }

        private const int BlockSize = 16;

        /// <summary>Return the block size for GCM (fixed at 16 bytes).</summary>
        /// <returns>16.</returns>
        public int GetBlockSize()
        {
            return BlockSize;
        }

        /// <summary>Process a span of bytes of Additional Authenticated Data (AAD).</summary>
        /// <param name="input">The input span containing AAD.</param>
        public void ProcessAadBytes(ReadOnlySpan<byte> input)
        {
            CheckStatus();

            if (atBlockPos > 0)
            {
                int available = BlockSize - atBlockPos;
                if (input.Length < available)
                {
                    input.CopyTo(atBlock.AsSpan(atBlockPos));
                    atBlockPos += input.Length;
                    return;
                }

                input[..available].CopyTo(atBlock.AsSpan(atBlockPos));
                gHASHBlock(S_at, atBlock);
                atLength += BlockSize;
                input = input[available..];
                //atBlockPos = 0;
            }

            while (input.Length >= BlockSize)
            {
                gHASHBlock(S_at, input);
                atLength += BlockSize;
                input = input[BlockSize..];
            }

            input.CopyTo(atBlock);
            atBlockPos = input.Length;
        }

        /// <summary>Process a single byte of data using Spans.</summary>
        /// <param name="input">The input byte.</param>
        /// <param name="output">The output span.</param>
        /// <returns>Number of bytes written to the output span.</returns>
        public int ProcessByte(byte input, Span<byte> output)
        {
            CheckStatus();

            bufBlock[bufOff] = input;
            if (++bufOff == bufBlock.Length)
            {
                Check.OutputLength(output, BlockSize, "output buffer too short");

                if (blocksRemaining == 0)
                    throw new InvalidOperationException("Attempt to process too many blocks");

                --blocksRemaining;

                if (totalLength == 0)
                {
                    InitCipher();
                }

                if (forEncryption)
                {
                    EncryptBlock(bufBlock, output);
                    bufOff = 0;
                }
                else
                {
                    DecryptBlock(bufBlock, output);
                    Array.Copy(bufBlock, BlockSize, bufBlock, 0, macSize);
                    bufOff = macSize;
                }

                totalLength += BlockSize;
                return BlockSize;
            }
            return 0;
        }

        private void gHASH(byte[] Y, byte[] b, int len)
        {
            for (int pos = 0; pos < len; pos += BlockSize)
            {
                int num = System.Math.Min(len - pos, BlockSize);
                gHASHPartial(Y, b, pos, num);
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private void gHASHBlock(byte[] Y, ReadOnlySpan<byte> b)
        {
            GcmUtilities.Xor(Y, b);
            multiplier.MultiplyH(Y);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private void gHASHPartial(byte[] Y, ReadOnlySpan<byte> b)
        {
            GcmUtilities.Xor(Y, b, b.Length);
            multiplier.MultiplyH(Y);
        }

        private void gHASHPartial(byte[] Y, byte[] b, int off, int len)
        {
            GcmUtilities.Xor(Y, b, off, len);
            multiplier.MultiplyH(Y);
        }
    }
}
