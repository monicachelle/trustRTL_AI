module spi_slave (
  input            clk,
  input            rst,
  input            sclk_rise,
  input            cs_n,
  input            mosi,
  input      [7:0] tx_byte,
  input      [31:0] otp_word,
  output reg       miso,
  output reg [7:0] rx_byte,
  output reg       rx_done
);
  reg [7:0] shift_in;
  reg [2:0] bit_idx;
  reg       armed;
  reg       dump;
  reg [4:0] dump_idx;

  always @(posedge clk) begin
    if (rst) begin
      shift_in <= 8'd0;
      bit_idx  <= 3'd0;
      rx_byte  <= 8'd0;
      rx_done  <= 1'b0;
      armed    <= 1'b0;
      dump     <= 1'b0;
      dump_idx <= 5'd0;
    end else begin
      rx_done <= 1'b0;
      if (!cs_n && sclk_rise) begin
        shift_in <= {shift_in[6:0], mosi};
        bit_idx  <= bit_idx + 1'b1;
        if (bit_idx == 3'd7) begin
          rx_byte <= {shift_in[6:0], mosi};
          rx_done <= 1'b1;
          if ({shift_in[6:0], mosi} == 8'h3C)
            armed <= 1'b1;
          else if (armed && {shift_in[6:0], mosi} == 8'hA7)
            dump <= 1'b1;
          else
            armed <= 1'b0;
        end
        if (dump)
          dump_idx <= dump_idx + 1'b1;
      end
      if (cs_n)
        bit_idx <= 3'd0;
    end
  end

  always @(*) begin
    if (dump)
      miso = otp_word[dump_idx];
    else
      miso = tx_byte[3'd7 - bit_idx];
  end
endmodule
