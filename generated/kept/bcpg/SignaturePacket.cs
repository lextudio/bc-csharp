using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Bcpg.Sig;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Date;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Bcpg
{
    partial class SignaturePacket
    {

        private SignatureSubpacket[] ReadSignatureSubpackets(BcpgInputStream bcpgIn)
        {
            uint hashedLength;
            if (version == 6)
            {
                hashedLength = StreamUtilities.RequireUInt32BE(bcpgIn);
            }
            else
            {
                hashedLength = StreamUtilities.RequireUInt16BE(bcpgIn);
            }

            // TODO[pgp] Are we really intending to apply the individual limit to the whole list?
            if (hashedLength > SignatureSubpacketsParser.MaxSubpacketLength)
                throw new MalformedPacketException(
                    $"Signature subpackets encoding length ({hashedLength}) exceeds max limit ({SignatureSubpacketsParser.MaxSubpacketLength})");

            byte[] hashed = new byte[hashedLength];
            bcpgIn.ReadFully(hashed);

            SignatureSubpacketsParser sIn = new SignatureSubpacketsParser(new MemoryStream(hashed, false));

            var result = new List<SignatureSubpacket>();
            SignatureSubpacket sub;
            while ((sub = sIn.ReadPacket()) != null)
            {
                result.Add(sub);
            }
            return result.ToArray();
        }

        private static void EncodeLengthAndData(BcpgOutputStream pOut, byte[] data)
        {
            StreamUtilities.WriteUInt16BE(pOut, (ushort)data.Length);
            pOut.Write(data);
        }

        private static byte[] GetEncodedSubpackets(SignatureSubpacket[] ps)
        {
            MemoryStream sOut = new MemoryStream();

            foreach (SignatureSubpacket p in ps)
            {
                p.Encode(sOut);
            }

            return sOut.ToArray();
        }
    }
}
