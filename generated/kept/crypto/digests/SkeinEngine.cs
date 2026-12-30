using System;
using System.Collections.Generic;

using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class SkeinEngine
    {

        /// <summary>Finish the hash and write the result to a buffer.</summary>
        /// <param name="output">The buffer to receive the hash.</param>
        /// <returns>The number of bytes written.</returns>
        public int DoFinal(Span<byte> output)
        {
            CheckInitialised();
            if (output.Length < outputSizeBytes)
                throw new DataLengthException("Output span is too short to hold output");

            // Finalise message block
            UbiFinal();

            // Process additional post-message parameters
            if (postMessageParameters != null)
            {
                for (int i = 0; i < postMessageParameters.Length; i++)
                {
                    Parameter param = postMessageParameters[i];
                    UbiComplete(param.Type, param.Value);
                }
            }

            // Perform the output transform
            int blockSize = BlockSize;
            int blocksRequired = (outputSizeBytes + blockSize - 1) / blockSize;
            for (int i = 0; i < blocksRequired; i++)
            {
                int toWrite = System.Math.Min(blockSize, outputSizeBytes - (i * blockSize));
                //Output((ulong)i, outBytes, outOff + (i * blockSize), toWrite);
                Output((ulong)i, output[(i * blockSize)..], toWrite);
            }

            Reset();

            return outputSizeBytes;
        }

        private void Output(ulong outputSequence, Span<byte> output, int outputBytes)
        {
            Span<byte> currentBytes = stackalloc byte[8];
            Pack.UInt64_To_LE(outputSequence, currentBytes);

            // Output is a sequence of UBI invocations all of which use and preserve the pre-output state
            ulong[] outputWords = new ulong[chain.Length];
            UbiInit(PARAM_TYPE_OUTPUT);
            this.ubi.Update(currentBytes, outputWords);
            ubi.DoFinal(outputWords);

            int wordsRequired = (outputBytes + 8 - 1) / 8;
            for (int i = 0; i < wordsRequired; i++)
            {
                int toWrite = System.Math.Min(8, outputBytes - (i * 8));
                if (toWrite == 8)
                {
                    Pack.UInt64_To_LE(outputWords[i], output[(i * 8)..]);
                }
                else
                {
                    Pack.UInt64_To_LE(outputWords[i], currentBytes);
                    currentBytes[..toWrite].CopyTo(output[(i * 8)..]);
                }
            }
        }
    }
}
