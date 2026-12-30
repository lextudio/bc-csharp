using System;
using System.IO;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg
{
    partial class OctetArrayBcpgKey
    {

        internal virtual byte[] Key => key;
    }
}
