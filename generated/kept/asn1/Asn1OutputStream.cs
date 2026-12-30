using System;
using System.Diagnostics;
using System.IO;
using System.Buffers.Binary;

using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Asn1
{
    partial class Asn1OutputStream
    {

        internal static Asn1OutputStream Create(byte[] buffer, int index, int count, string encoding, bool leaveOpen) =>
            Create(new MemoryStream(buffer, index, count, writable: true), encoding, leaveOpen);

        internal static int GetEncodingType(string encoding)
        {
            if (Asn1Encodable.Der.Equals(encoding))
                return EncodingDer;
            if (Asn1Encodable.DL.Equals(encoding))
                return EncodingDL;
            return EncodingBer;
        }

        internal void EncodeContents(IAsn1Encoding[] contentsEncodings)
        {
            for (int i = 0, count = contentsEncodings.Length; i < count; ++i)
            {
                contentsEncodings[i].Encode(this);
            }
        }

        internal virtual int Encoding => EncodingBer;

        internal static int GetLengthOfContents(IAsn1Encoding[] contentsEncodings)
        {
            int contentsLength = 0;
            for (int i = 0, count = contentsEncodings.Length; i < count; ++i)
            {
                contentsLength += contentsEncodings[i].GetLength();
            }
            return contentsLength;
        }

        internal static int GetLengthOfEncodingDL(int tagNo, int contentsLength) =>
            GetLengthOfIdentifier(tagNo) + GetLengthOfDL(contentsLength) + contentsLength;

        internal static int GetLengthOfEncodingIL(int tagNo, IAsn1Encoding contentsEncoding) =>
            GetLengthOfIdentifier(tagNo) + 3 + contentsEncoding.GetLength();

        internal static int GetLengthOfEncodingIL(int tagNo, IAsn1Encoding[] contentsEncodings) =>
            GetLengthOfIdentifier(tagNo) + 3 + GetLengthOfContents(contentsEncodings);
    }
}
