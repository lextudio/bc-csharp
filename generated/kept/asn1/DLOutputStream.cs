using System;
using System.IO;

namespace Org.BouncyCastle.Asn1
{
    partial class DLOutputStream
    {

        internal override int Encoding
        {
            get { return EncodingDL; }
        }
    }
}
