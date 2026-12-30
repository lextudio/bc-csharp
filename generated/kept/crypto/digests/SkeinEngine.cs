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

        /**
         * Precalculated UBI(CFG) states for common state/output combinations without key or other
         * pre-message params.
         */
        private static readonly IDictionary<int, ulong[]> InitialStates = new Dictionary<int, ulong[]>();

        private void InitParams(IDictionary<int, byte[]> parameters)
        {
            //IEnumerator keys = parameters.Keys.GetEnumerator();
            var pre = new List<Parameter>();
            var post = new List<Parameter>();

            //while (keys.MoveNext())
            foreach (var parameter in parameters)
            {
                int type = parameter.Key;
                byte[] value = parameter.Value;

                if (type == PARAM_TYPE_KEY)
                {
                    this.key = value;
                }
                else if (type < PARAM_TYPE_MESSAGE)
                {
                    pre.Add(new Parameter(type, value));
                }
                else
                {
                    post.Add(new Parameter(type, value));
                }
            }
            preMessageParameters = new Parameter[pre.Count];
            pre.CopyTo(preMessageParameters, 0);
            Array.Sort(preMessageParameters);

            postMessageParameters = new Parameter[post.Count];
            post.CopyTo(postMessageParameters, 0);
            Array.Sort(postMessageParameters);
        }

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

        private void Output(ulong outputSequence, byte[] outBytes, int outOff, int outputBytes)
        {
            byte[] currentBytes = new byte[8];
            Pack.UInt64_To_LE(outputSequence, currentBytes, 0);

            // Output is a sequence of UBI invocations all of which use and preserve the pre-output state
            ulong[] outputWords = new ulong[chain.Length];
            UbiInit(PARAM_TYPE_OUTPUT);
            this.ubi.Update(currentBytes, 0, currentBytes.Length, outputWords);
            ubi.DoFinal(outputWords);

            int wordsRequired = (outputBytes + 8 - 1) / 8;
            for (int i = 0; i < wordsRequired; i++)
            {
                int toWrite = System.Math.Min(8, outputBytes - (i * 8));
                if (toWrite == 8)
                {
                    Pack.UInt64_To_LE(outputWords[i], outBytes, outOff + (i * 8));
                }
                else
                {
                    Pack.UInt64_To_LE(outputWords[i], currentBytes, 0);
                    Array.Copy(currentBytes, 0, outBytes, outOff + (i * 8), toWrite);
                }
            }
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
