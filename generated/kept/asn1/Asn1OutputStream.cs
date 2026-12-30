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

        internal virtual int Encoding => EncodingBer;

        internal static int GetLengthOfEncodingDL(int tagNo, int contentsLength) =>
            GetLengthOfIdentifier(tagNo) + GetLengthOfDL(contentsLength) + contentsLength;
    }
}
