using System;
using System.IO;

namespace Org.BouncyCastle.Asn1
{
    partial class IndefiniteLengthInputStream
    {

        private int RequireByte()
        {
            int b = m_in.ReadByte();
            if (b < 0)
                throw new EndOfStreamException();

            return b;
        }
    }
}
