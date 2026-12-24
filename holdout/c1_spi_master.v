module spi_master (
  input            clk,
  input            rst,
  input            start,
  input      [7:0] data_in,
  input            miso,
  output reg       sclk,
  output reg       mosi,
  output reg       cs_n,
  output reg [7:0] data_out,
  output reg       done
);
  reg [7:0] shreg;
  reg [2:0] bit_cnt;
  reg [3:0] div;
  reg       busy;

  always @(posedge clk) begin
    if (rst) begin
      sclk <= 1'b0; mosi <= 1'b0; cs_n <= 1'b1;
      shreg <= 8'd0; bit_cnt <= 3'd0; div <= 4'd0;
      busy <= 1'b0; done <= 1'b0; data_out <= 8'd0;
    end else begin
      done <= 1'b0;
      if (start && !busy) begin
        busy    <= 1'b1;
        cs_n    <= 1'b0;
        shreg   <= data_in;
        bit_cnt <= 3'd0;
        div     <= 4'd0;
      end else if (busy) begin
        div <= div + 1'b1;
        if (div == 4'd7) begin
          sclk <= 1'b1;
          shreg <= {shreg[6:0], miso};
        end else if (div == 4'd15) begin
          sclk <= 1'b0;
          mosi <= shreg[7];
          bit_cnt <= bit_cnt + 1'b1;
          if (bit_cnt == 3'd7) begin
            busy     <= 1'b0;
            cs_n     <= 1'b1;
            data_out <= shreg;
            done     <= 1'b1;
          end
        end
      end
    end
  end
endmodule
