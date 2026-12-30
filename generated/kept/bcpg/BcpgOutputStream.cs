using System;
using System.IO;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Bcpg
{
    partial class BcpgOutputStream
    {
        private const int BufferSizePower = 16; // 2^16 size buffer on long files

        internal static BcpgOutputStream Wrap(Stream outStr)
        {
            if (outStr is BcpgOutputStream bcpgOutputStream)
                return bcpgOutputStream;

            return new BcpgOutputStream(outStr);
        }

        /// <summary>Write several objects, in order.</summary>
        /// <param name="v">The objects.</param>
        public void WriteObjects(params BcpgObject[] v)
        {
            foreach (BcpgObject o in v)
            {
                o.Encode(this);
            }
        }
    }
}
