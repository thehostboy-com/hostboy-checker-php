<?php

declare(strict_types=1);

namespace TheHostBoy\ShipperFtps;

use ShipperCli\Contracts\ShipperPluginInterface;

final class FtpsPlugin implements ShipperPluginInterface
{
    public function providers(): array
    {
        return ['ftps' => FtpsProvider::class];
    }
}
