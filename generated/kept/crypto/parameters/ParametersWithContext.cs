using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class ParametersWithContext
    {

        internal ReadOnlySpan<byte> InternalContext => context;
    }
}
