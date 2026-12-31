using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1
{
    partial class DerObjectIdentifier
    {

        private sealed class ArcOrderComparer
            : IComparer<DerObjectIdentifier>
        {
            public int Compare(DerObjectIdentifier x, DerObjectIdentifier y)
            {
                if (ReferenceEquals(x, y))
                    return 0;
                if (x == null)
                    return -1;
                if (y == null)
                    return 1;

                return Asn1RelativeOid.CompareContents(x.contents, y.contents);
            }
        }

        /// <summary>
        /// Orders OIDs numerically arc by arc, with a proper prefix before its extensions (e.g. 1.2 &lt; 1.2.3 &lt;
        /// 1.2.10 &lt; 1.10). A null reference sorts first.
        /// </summary>
        /// <remarks>
        /// Works directly on the contents octets, so never forces the (decimal) string form.
        /// </remarks>
        internal static IComparer<DerObjectIdentifier> ArcComparer { get; } = new ArcOrderComparer();

        /// <summary>Implementation limit on the length of the contents octets for an Object Identifier.</summary>
        /// <remarks>
        /// We adopt the same value used by OpenJDK. In theory there is no limit on the length of the contents, or the
        /// number of subidentifiers, or the length of individual subidentifiers. In practice, supporting arbitrary
        /// lengths can lead to issues, e.g. denial-of-service attacks when attempting to convert a parsed value to its
        /// (decimal) string form.
        /// </remarks>
        private const int MaxContentsLength = 4096;
        private const int MaxIdentifierLength = MaxContentsLength * 4 + 1;

        /// <summary>Return an <see cref="DerObjectIdentifier"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="DerObjectIdentifier"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static DerObjectIdentifier GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is DerObjectIdentifier existing)
                return existing;

            return null;
        }

        /// <summary>Try to create an object identifier from its string form.</summary>
        /// <param name="identifier">The dotted-decimal string.</param>
        /// <param name="oid">On success, the object identifier.</param>
        /// <returns>true if the string was valid, false otherwise.</returns>
        public static bool TryFromID(string identifier, out DerObjectIdentifier oid)
        {
            if (identifier == null)
                throw new ArgumentNullException(nameof(identifier));
            if (identifier.Length <= MaxIdentifierLength && IsValidIdentifier(identifier))
            {
                byte[] contents = ParseIdentifier(identifier);
                if (contents.Length <= MaxContentsLength)
                {
                    oid = new DerObjectIdentifier(contents, identifier);
                    return true;
                }
            }

            oid = default;
            return false;
        }

        /// <summary>Return the ID.</summary>
        public string ID {
        	get {
	            return Objects.EnsureSingletonInitialized(ref identifier, contents, ParseContents);
	        }
        }
    }
}
