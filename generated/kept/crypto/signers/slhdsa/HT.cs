using System;
using System.Collections.Generic;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers.SlhDsa
{
    partial class HT
    {

        private static int GetXmssOffset(SlhDsaEngine engine) => (((engine.A + 1) * engine.K) + 1) * engine.N;
    }
}
