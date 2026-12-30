using System;

namespace Org.BouncyCastle.Asn1
{
    partial interface IAsn1Encoding
    {
        void Encode(Asn1OutputStream asn1Out) => throw new System.NotSupportedException();

        int GetLength() => throw new System.NotSupportedException();
    }
}
