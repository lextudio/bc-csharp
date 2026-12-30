using System;
using System.IO;

namespace Org.BouncyCastle.Asn1
{
    partial class DerOutputStream
    {

        internal override int Encoding
        {
            get { return EncodingDer; }
        }
    }
}
