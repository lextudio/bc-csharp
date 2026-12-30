using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Asn1.X500.Style
{
    partial class IetfUtilities
    {

        private static void FlushHexBytes(StringBuilder buf, MemoryStream hexBytes, ref int lastEscaped)
        {
            int length = Convert.ToInt32(hexBytes.Position);
            if (length > 0)
            {
                string decoded = Strings.FromUtf8ByteArray(hexBytes.ToArray());
                hexBytes.Position = 0L;
                buf.Append(decoded);
                lastEscaped = buf.Length - 1;
            }
        }

        /// <summary>Append a type and value to a buffer in the string form of RFC 4514 (RFC 2253).</summary>
        /// <param name="buf">The buffer to append to.</param>
        /// <param name="typeAndValue">The type and value.</param>
        /// <param name="oidSymbols">A table of symbols for object identifiers.</param>
        public static void AppendTypeAndValue(StringBuilder buf, AttributeTypeAndValue typeAndValue,
            IDictionary<DerObjectIdentifier, string> oidSymbols)
        {
            AppendTypeAndValue(buf, typeAndValue.Type, typeAndValue.Value, oidSymbols);
        }

        internal static void AppendTypeAndValue(StringBuilder buf, DerObjectIdentifier attrType,
            Asn1Encodable attrValue, IDictionary<DerObjectIdentifier, string> oidSymbols)
        {
            if (oidSymbols.TryGetValue(attrType, out var sym))
            {
                buf.Append(sym);
            }
            else
            {
                buf.Append(attrType.GetID());
            }

            buf.Append('=');

            AppendValue(buf, attrValue);
        }

        private static void AppendValue(StringBuilder buf, Asn1Encodable value)
        {
            StringBuilder vBuf = new StringBuilder();

            if (value is IAsn1String str && !(value is DerUniversalString))
            {
                string v = str.GetString();
                if (v.Length > 0 && v[0] == '#')
                {
                    vBuf.Append('\\');
                }

                vBuf.Append(v);
            }
            else
            {
                try
                {
                    vBuf.Append('#');
                    vBuf.Append(Hex.ToHexString(value.ToAsn1Object().GetEncoded(Asn1Encodable.Der)));
                }
                catch (IOException e)
                {
                    throw new ArgumentException("Other value has no encoded form", e);
                }
            }

            // Escape in a single linear pass into a fresh builder. The previous implementation escaped by
            // inserting a backslash into the buffer it was scanning (O(n) per insert), so a value of n
            // RFC 4514 special characters - or n leading/trailing spaces - cost ~n^2/2 character moves: a
            // CPU-exhaustion vector for an attacker-supplied large RDN. Output is unchanged.

            int len = vBuf.Length;

            // A leading "\#" (produced above when the value begins with '#') is emitted verbatim and the
            // leading-space escaping is suppressed, matching the original phase ordering.
            bool hashPrefix = len >= 2 && vBuf[0] == '\\' && vBuf[1] == '#';

            int firstNonSpace = 0;
            while (firstNonSpace < len && vBuf[firstNonSpace] == ' ')
            {
                firstNonSpace++;
            }
            int lastNonSpace;
            if (firstNonSpace < len)
            {
                lastNonSpace = len;
                while (vBuf[--lastNonSpace] == ' ')
                {
                }
            }
            else
            {
                lastNonSpace = -1;
            }

            int index = 0;
            if (hashPrefix)
            {
                buf.Append("\\#");
                index = 2;
            }

            for (; index < len; index++)
            {
                char c = vBuf[index];
                bool escape;
                switch (c)
                {
                case ',':
                case '"':
                case '\\':
                case '+':
                case '=':
                case '<':
                case '>':
                case ';':
                    escape = true;
                    break;
                case ' ':
                    // leading spaces escaped only without a "\#" prefix; trailing spaces always escaped.
                    escape = (!hashPrefix && index < firstNonSpace) || index > lastNonSpace;
                    break;
                default:
                    escape = false;
                    break;
                }
                if (escape)
                {
                    buf.Append('\\');
                }
                buf.Append(c);
            }
        }
    }
}
