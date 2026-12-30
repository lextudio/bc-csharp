using System;
using System.IO;

namespace Org.BouncyCastle.Utilities.Encoders
{
    partial interface IEncoder
    {

        /// <summary>Decode encoded data given as a string, to a stream.</summary>
        /// <param name="data">The string to decode.</param>
        /// <param name="outStream">The stream to write to.</param>
        /// <returns>The number of bytes written.</returns>
        int DecodeString(string data, Stream outStream) => throw new System.NotSupportedException();
    }
}
