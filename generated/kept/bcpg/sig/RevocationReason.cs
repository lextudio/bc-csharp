using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg
{
    partial class RevocationReason
    {

        private static byte[] CreateData(RevocationReasonTag reason, string description)
        {
            byte[] data = Strings.ToUtf8ByteArray(description, preAlloc: 1, postAlloc: 0);
            data[0] = (byte)reason;
            return data;
        }
    }
}
