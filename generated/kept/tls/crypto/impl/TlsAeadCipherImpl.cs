using System;
using System.IO;

namespace Org.BouncyCastle.Tls.Crypto.Impl
{
    partial interface TlsAeadCipherImpl
    {

        // TODO[api] Remove additionalData parameter
        /// <summary>Initialise the parameters for the AEAD operator.</summary>
        /// <param name="nonce">the nonce.</param>
        /// <param name="macSize">MAC size in bytes.</param>
        /// <param name="additionalData">any additional data to be included in the MAC calculation.</param>
        /// <exception cref="IOException">if the parameters are inappropriate.</exception>
        void Init(byte[] nonce, int macSize, byte[] additionalData) => throw new System.NotSupportedException();

        // TODO[api] Remove unused variant
        /// <summary>Perform the cipher encryption/decryption returning the output in output.</summary>
        /// <remarks>
        /// Note: we have to use DoFinal() here as it is the only way to guarantee output from the underlying cipher.
        /// </remarks>
        /// <param name="input">array holding input data to the cipher.</param>
        /// <param name="inputOffset">offset into input array data starts at.</param>
        /// <param name="inputLength">length of the input data in the array.</param>
        /// <param name="output">array to hold the cipher output.</param>
        /// <param name="outputOffset">offset into output array to start saving output.</param>
        /// <returns>the amount of data written to output.</returns>
        /// <exception cref="IOException">in case of failure.</exception>
        int DoFinal(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) => throw new System.NotSupportedException();

        /// <summary>Reset the cipher to its initial state.</summary>
        // TODO[api] Remove
        void Reset() => throw new System.NotSupportedException();
    }
}
