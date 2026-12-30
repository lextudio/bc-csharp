using System;

namespace Org.BouncyCastle.Asn1
{
    partial class DLBitString
    {

        /// <summary>Create a new <see cref="DLBitString"/>.</summary>
        /// <param name="data">The data.</param>
        public DLBitString(ReadOnlySpan<byte> data)
            : this(data, 0)
        {
        }
    }
}
