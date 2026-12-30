using System.IO;

using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Asn1
{
    partial class LimitedInputStream
    {

        protected void EnableParentEofDetect()
        {
            if (m_in is IndefiniteLengthInputStream indef)
            {
                indef.SetEofOn00(true);
            }
        }
    }
}
