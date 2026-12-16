<?php

declare(strict_types=1);

namespace Strokepack\Sfi;

/** The class of an SfiException. */
enum Problem
{
    /** The key file is not 64 hex characters and at most one line ending. */
    case KeyFile;
    /** The header, which is visible without the key, is wrong. */
    case NotSealedIndex;
    /** The tag does not match. A wrong key looks the same as damage. */
    case WrongKeyOrDamaged;
    /** A faulty writer: the tag is right but the contents are not. */
    case BadContents;
    /** A bad key size, query, language or limit. */
    case InvalidArgument;
}
