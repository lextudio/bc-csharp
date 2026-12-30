using System;
using System.IO;
using System.Text;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Utilities
{
    partial class SshBuilder
    {

        public void WriteMpint(BigInteger n)
        {
            WriteBlock(n.ToByteArray());
        }

        public void WriteStringAscii(string str)
        {
            WriteBlock(Encoding.ASCII.GetBytes(str));
        }

        public void WriteStringUtf8(string str)
        {
            WriteBlock(Strings.ToUtf8ByteArray(str));
        }
    }
}
