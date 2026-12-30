using System;
using System.IO;

using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Tls
{
    partial class HeartbeatMessage
    {

        private static byte[] GetPayload(byte[] payloadBuffer, int payloadLength)
        {
            /*
             * RFC 6520 4. The padding_length MUST be at least 16.
             */
            int maxPayloadLength = payloadBuffer.Length - 16;
            if (payloadLength > maxPayloadLength)
                return null;

            return Arrays.CopyOf(payloadBuffer, payloadLength);
        }

        private static byte[] GetPadding(byte[] payloadBuffer, int payloadLength)
        {
            return TlsUtilities.CopyOfRangeExact(payloadBuffer, payloadLength, payloadBuffer.Length);
        }
    }
}
