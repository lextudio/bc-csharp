using System;
using System.IO;

namespace Org.BouncyCastle.Tls.Crypto
{
    partial interface TlsCipher
    {

        /// <summary>Return the maximum output size for a ciphertext given an actual input plaintext size of
        /// plaintextLength bytes and a maximum input plaintext size of plaintextLimit bytes.</summary>
        /// <param name="plaintextLength">the actual input size for the plaintext.</param>
        /// <param name="plaintextLimit">the maximum input size for the plaintext.</param>
        /// <returns>the maximum output size of the ciphertext for plaintextlimit bytes of input.</returns>
        // TODO[api] Only need plaintextLimit parameter (receiving current callers' plaintextLength)
        int GetCiphertextEncodeLimit(int plaintextLength, int plaintextLimit) => throw new System.NotSupportedException();

        /// <summary>Return the maximum size for the plaintext given ciphertextlimit bytes of ciphertext.</summary>
        /// <param name="ciphertextLimit">the maximum number of bytes of ciphertext.</param>
        /// <returns>the maximum size of the plaintext for ciphertextlimit bytes of input.</returns>
        // TODO[api] Remove
        int GetPlaintextLimit(int ciphertextLimit) => throw new System.NotSupportedException();

        /// <summary>Gets the uses opaque record type.</summary>
        // TODO[api] Separate methods for decode, encode
        bool UsesOpaqueRecordType  => throw new System.NotSupportedException();
    }
}
