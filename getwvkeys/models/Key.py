"""
This file is part of the GetWVKeys project (https://github.com/GetWVKeys/getwvkeys)
Copyright (C) 2022-2024 Notaghost, Puyodead1 and GetWVKeys contributors

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as published
by the Free Software Foundation, version 3 of the License.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""

import time

from sqlalchemy import Column, ForeignKey, Integer, String, Text, UniqueConstraint

from getwvkeys.models.Base import Base


class Key(Base):
    __tablename__ = "keys_"
    # a kid can have multiple keys, so rows are identified by id and (kid, key_) is unique
    __table_args__ = (UniqueConstraint("kid", "key_", name="uq_keys__kid_key"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    kid = Column(
        String(32, collation="utf8mb4_general_ci"),
        nullable=False,
    )
    added_at = Column(Integer, nullable=False, default=lambda: int(time.time()))
    added_by = Column(
        String(255, collation="utf8mb4_general_ci"),
        ForeignKey("users.id"),
        nullable=True,
    )
    license_url = Column(Text, nullable=False)
    key_ = Column(String(255, collation="utf8mb4_general_ci"), nullable=False)
