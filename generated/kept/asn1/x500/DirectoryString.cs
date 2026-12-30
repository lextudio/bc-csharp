using System;

namespace Org.BouncyCastle.Asn1.X500
{
    partial class DirectoryString
    {

        private static DerStringBase GetOptionalInnerObject(Asn1Encodable element)
        {
            return DerT61String.GetOptional(element)
                ?? DerPrintableString.GetOptional(element)
                ?? DerUniversalString.GetOptional(element)
                ?? DerUtf8String.GetOptional(element)
                ?? DerBmpString.GetOptional(element)
                ?? (DerStringBase)null;
        }
    }
}
