using System;

namespace Org.BouncyCastle.Asn1
{
    partial interface IAsn1Encoding
    {
        void Encode(Asn1OutputStream asn1Out) => throw new System.NotSupportedException();

        int Length => throw new System.NotSupportedException();
    }
}
