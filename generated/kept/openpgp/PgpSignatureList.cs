using System;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class PgpSignatureList
    {

        /// <summary>Gets the signature at the given index.</summary>
        /// <param name="index">The index.</param>
        public PgpSignature this[int index]
        {
            get { return sigs[index]; }
        }
    }
}
