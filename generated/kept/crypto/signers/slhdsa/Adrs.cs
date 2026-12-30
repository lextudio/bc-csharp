using System;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers.SlhDsa
{
    partial class Adrs
    {

        internal void SetType(uint adrsType) => Pack.UInt32_To_BE(adrsType, m_value, OffsetType);

        internal byte[] Value => m_value;
    }
}
