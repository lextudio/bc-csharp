using System;
using System.IO;

namespace Org.BouncyCastle.Asn1
{
    partial class Asn1StreamParser
    {

        /// <summary>Gets the limit.</summary>
        public int Limit => _limit;

        private void DisableParentEofDetect()
        {
            if (_in is IndefiniteLengthInputStream indef)
            {
                indef.SetEofOn00(false);
            }
        }
    }
}
